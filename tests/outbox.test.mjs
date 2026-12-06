import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import { createBrowserExposureEvent } from "../lib/events.js";
import { DEFAULT_OUTBOX_LIMITS, DeliveryState, OUTBOX_DB_NAME, createOutbox } from "../lib/outbox.js";
import {
  OUTBOX_ALARM_NAME,
  TransportOutcome,
  createChromeAlarmsScheduler,
  createOutboxUploader,
  createUnpairedCompanionTransport
} from "../lib/uploader.js";
import { formatDeveloperOutboxSummary } from "../ui/panel-helpers.js";

/**
 * Faithful in-memory transactional IndexedDB test implementation with persistent store across close/reopen.
 */
function createFakeIndexedDB() {
  const databases = new Map();
  let failOpenError = null;
  let failTransactionError = null;

  function makeRequest(executor) {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    queueMicrotask(() => executor(req));
    return req;
  }

  return {
    _databases: databases,
    setFailOpen(err) { failOpenError = err; },
    setFailTransaction(err) { failTransactionError = err; },
    open(name, version = 1) {
      const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
      queueMicrotask(() => {
        if (failOpenError) {
          req.error = failOpenError;
          if (req.onerror) req.onerror({ target: req });
          return;
        }
        let dbState = databases.get(name);
        const isNew = !dbState;
        if (isNew) {
          dbState = { name, version, stores: new Map() };
          databases.set(name, dbState);
        } else if (version > dbState.version) {
          dbState.version = version;
        }

        const makeDbHandle = () => ({
          name,
          version: dbState.version,
          objectStoreNames: {
            contains: storeName => dbState.stores.has(storeName)
          },
          createObjectStore(storeName, { keyPath = "id" } = {}) {
            if (!dbState.stores.has(storeName)) {
              dbState.stores.set(storeName, { keyPath, records: new Map(), indexes: new Map() });
            }
            const s = dbState.stores.get(storeName);
            return {
              createIndex(indexName, indexKeyPath, options = {}) {
                s.indexes.set(indexName, { keyPath: indexKeyPath, options });
              }
            };
          },
          transaction(storeNames, mode = "readonly") {
            const names = Array.isArray(storeNames) ? storeNames : [storeNames];
            const tx = {
              mode,
              error: null,
              oncomplete: null,
              onerror: null,
              onabort: null,
              _pending: 0,
              _failed: false
            };

            // Snapshot for atomic rollback on tx error
            const snapshot = new Map();
            if (mode === "readwrite") {
              for (const n of names) {
                const st = dbState.stores.get(n);
                if (st) snapshot.set(n, new Map([...st.records.entries()].map(([k, v]) => [k, structuredClone(v)])));
              }
            }

            const settleCheck = () => {
              queueMicrotask(() => {
                if (tx._pending === 0 && !tx._failed) {
                  if (tx.oncomplete) tx.oncomplete({ target: tx });
                }
              });
            };

            const scheduleOp = fn => {
              tx._pending++;
              return makeRequest(opReq => {
                if (failTransactionError) {
                  tx._pending--;
                  tx._failed = true;
                  if (mode === "readwrite") {
                    for (const [n, oldRecords] of snapshot.entries()) {
                      dbState.stores.get(n).records = oldRecords;
                    }
                  }
                  opReq.error = failTransactionError;
                  tx.error = failTransactionError;
                  if (opReq.onerror) opReq.onerror({ target: opReq });
                  if (tx.onerror) tx.onerror({ target: tx });
                  return;
                }
                try {
                  opReq.result = fn();
                  tx._pending--;
                  if (opReq.onsuccess) opReq.onsuccess({ target: opReq });
                } catch (err) {
                  tx._pending--;
                  tx._failed = true;
                  if (mode === "readwrite") {
                    for (const [n, oldRecords] of snapshot.entries()) {
                      dbState.stores.get(n).records = oldRecords;
                    }
                  }
                  opReq.error = err;
                  tx.error = err;
                  if (opReq.onerror) opReq.onerror({ target: opReq });
                  if (tx.onerror) tx.onerror({ target: tx });
                }
                settleCheck();
              });
            };

            tx.objectStore = storeName => {
              const store = dbState.stores.get(storeName);
              if (!store) throw new Error(`Object store not found: ${storeName}`);
              return {
                get: key => scheduleOp(() => {
                  const val = store.records.get(key);
                  return val === undefined ? undefined : structuredClone(val);
                }),
                getAll: () => scheduleOp(() => [...store.records.values()].map(v => structuredClone(v))),
                put: value => {
                  if (mode !== "readwrite") throw new Error("ReadOnlyError");
                  return scheduleOp(() => {
                    const cloned = structuredClone(value);
                    const key = cloned[store.keyPath];
                    store.records.set(key, cloned);
                    return key;
                  });
                },
                delete: key => {
                  if (mode !== "readwrite") throw new Error("ReadOnlyError");
                  return scheduleOp(() => {
                    store.records.delete(key);
                    return undefined;
                  });
                },
                clear: () => {
                  if (mode !== "readwrite") throw new Error("ReadOnlyError");
                  return scheduleOp(() => {
                    store.records.clear();
                    return undefined;
                  });
                }
              };
            };

            queueMicrotask(settleCheck);
            return tx;
          },
          close() {}
        });

        const db = makeDbHandle();
        req.result = db;
        if (isNew && req.onupgradeneeded) req.onupgradeneeded({ target: req });
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }
  };
}

function makeEvent(overrides = {}) {
  const res = createBrowserExposureEvent({
    sourceOrigin: "https://app.example",
    destinationOrigin: "https://collector.example",
    method: "POST",
    sourceType: "localStorage",
    sourceLabel: "access_token",
    candidateKind: "auth_named",
    matchType: "exact_hmac_fingerprint",
    timestamp: "2026-12-06T11:00:00.000Z",
    ...overrides
  });
  assert.equal(res.ok, true);
  return res.event;
}

function createWorkerHarness({ initialLocal = {}, indexedDB = createFakeIndexedDB() } = {}) {
  const sessionBacking = new Map();
  const localBacking = new Map(Object.entries(initialLocal).map(([k, v]) => [k, structuredClone(v)]));
  const alarmsMap = new Map();
  const alarmListeners = [];
  const runtimeListeners = [];
  const beforeRequestListeners = [];
  const tabsMap = new Map([[1, { id: 1, url: "https://app.example/dashboard" }]]);
  const extId = "tt-phase1-ext-id";
  const dummyToken = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";

  const makeArea = backing => ({
    backing,
    get: async keys => {
      if (keys === null || keys === undefined) return Object.fromEntries(backing.entries());
      const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
      const out = {};
      for (const k of list) if (backing.has(k)) out[k] = structuredClone(backing.get(k));
      return out;
    },
    set: async items => {
      for (const [k, v] of Object.entries(items)) backing.set(k, structuredClone(v));
    },
    remove: async keys => {
      for (const k of (Array.isArray(keys) ? keys : [keys])) backing.delete(k);
    },
    clear: async () => backing.clear()
  });

  const panelSender = { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
  const tabSender = { id: extId, tab: { id: 1 }, url: "https://app.example/dashboard", frameId: 0 };

  let bootCount = 0;
  async function bootWorker() {
    bootCount++;
    runtimeListeners.length = 0;
    beforeRequestListeners.length = 0;
    alarmListeners.length = 0;

    globalThis.indexedDB = indexedDB;
    globalThis.chrome = {
      storage: {
        session: makeArea(sessionBacking),
        local: makeArea(localBacking),
        onChanged: { addListener: () => {} }
      },
      permissions: {
        contains: async () => true,
        onAdded: { addListener: () => {} },
        onRemoved: { addListener: () => {} }
      },
      tabs: {
        get: async id => ({ ...tabsMap.get(id) }),
        query: async () => [{ ...tabsMap.get(1) }],
        sendMessage: async () => ({ ok: true }),
        onUpdated: { addListener: () => {} },
        onRemoved: { addListener: () => {} }
      },
      scripting: {
        executeScript: async ({ target }) => {
          const scannerSource = await fs.readFile(new URL("../content/scanner.js", import.meta.url), "utf8");
          const mkStorage = entries => {
            const m = new Map(entries);
            return {
              get length() { return m.size; },
              key: i => [...m.keys()][i] ?? null,
              getItem: k => m.get(k) ?? null
            };
          };
          const sandbox = {
            location: { protocol: "https:", origin: "https://app.example" },
            document: { cookie: `session_cookie=${dummyToken}; path=/`, hidden: false, addEventListener: () => {} },
            localStorage: mkStorage([["access_token", dummyToken]]),
            sessionStorage: mkStorage([]),
            crypto: globalThis.crypto,
            TextEncoder: globalThis.TextEncoder,
            TextDecoder: globalThis.TextDecoder,
            Uint8Array: globalThis.Uint8Array,
            btoa: globalThis.btoa,
            atob: globalThis.atob,
            URL: globalThis.URL,
            Set: globalThis.Set,
            Map: globalThis.Map,
            Array: globalThis.Array,
            String: globalThis.String,
            Boolean: globalThis.Boolean,
            Math: globalThis.Math,
            setInterval: () => 1,
            clearInterval: () => {},
            addEventListener: () => {},
            chrome: {
              runtime: {
                sendMessage: msg => dispatchRuntime(msg, { ...tabSender, tab: { id: target.tabId } }),
                onMessage: { addListener: () => {} }
              }
            }
          };
          sandbox.window = sandbox;
          sandbox.top = sandbox;
          sandbox.globalThis = sandbox;
          vm.runInNewContext(scannerSource, sandbox);
          return [{ result: null }];
        }
      },
      sidePanel: { open: async () => {} },
      action: { onClicked: { addListener: () => {} } },
      alarms: {
        create: async (name, info) => { alarmsMap.set(name, info); },
        clear: async name => { alarmsMap.delete(name); return true; },
        onAlarm: { addListener: fn => alarmListeners.push(fn) }
      },
      webRequest: {
        onBeforeRequest: {
          hasListener: fn => beforeRequestListeners.includes(fn),
          addListener: fn => { if (!beforeRequestListeners.includes(fn)) beforeRequestListeners.push(fn); },
          removeListener: fn => {
            const idx = beforeRequestListeners.indexOf(fn);
            if (idx !== -1) beforeRequestListeners.splice(idx, 1);
          }
        }
      },
      runtime: {
        id: extId,
        getURL: p => `chrome-extension://${extId}/${p}`,
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: fn => runtimeListeners.push(fn) },
        sendMessage: (msg, sender = panelSender) => dispatchRuntime(msg, sender)
      }
    };

    await import(`../background/service-worker.js?p1=${Date.now()}-${bootCount}`);
  }

  async function dispatchRuntime(msg, sender = panelSender) {
    for (const fn of runtimeListeners) {
      let resolved = false;
      const out = await new Promise(resolve => {
        const ret = fn(msg, sender, r => { resolved = true; resolve(r); });
        if (ret !== true && !resolved) resolve(undefined);
      });
      if (out !== undefined) return out;
    }
    return undefined;
  }

  async function triggerExposureRequest({ query = "", bodyJson = null } = {}) {
    assert.equal(beforeRequestListeners.length, 1);
    const details = {
      requestId: `req-${Date.now()}-${Math.random()}`,
      tabId: 1,
      frameId: 0,
      initiator: "https://app.example",
      method: bodyJson ? "POST" : "GET",
      url: `https://collector.example/collect${query}`
    };
    if (bodyJson) {
      details.requestBody = {
        raw: [{ bytes: new TextEncoder().encode(JSON.stringify(bodyJson)).buffer }]
      };
    }
    beforeRequestListeners[0](details);
    await new Promise(r => setTimeout(r, 60));
  }

  return {
    indexedDB,
    sessionBacking,
    localBacking,
    alarmsMap,
    dummyToken,
    bootWorker,
    dispatchRuntime,
    triggerExposureRequest
  };
}

test("Phase 1 Test E: Personal Mode works independently when Developer Mode is disabled and writes zero outbox records", async () => {
  const h = createWorkerHarness();
  await h.bootWorker();

  const startRes = await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
  assert.equal(startRes.ok, true);
  await new Promise(r => setTimeout(r, 40));

  await h.triggerExposureRequest({ query: `?token=${encodeURIComponent(h.dummyToken)}` });

  const state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.ok, true);
  assert.equal(state.alerts.length, 1);
  assert.equal(state.developerMode.enabled, false);
  assert.equal(state.outbox.queuedCount, 0);

  // Confirm IndexedDB database has zero events stored
  const dbEntry = h.indexedDB._databases.get(OUTBOX_DB_NAME);
  const storedEvents = dbEntry ? [...dbEntry.stores.get("events").records.values()] : [];
  assert.equal(storedEvents.length, 0);
});

test("Phase 1 Test F & G: Developer Mode explicit opt-in queues subsequent findings durably across SW restart", async () => {
  const h = createWorkerHarness();
  await h.bootWorker();

  await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
  await new Promise(r => setTimeout(r, 40));

  // Pre-opt-in finding stays Personal-only
  await h.triggerExposureRequest({ query: `?token=${encodeURIComponent(h.dummyToken)}` });
  let devState = await h.dispatchRuntime({ type: "TT_GET_DEVELOPER_STATE" });
  assert.equal(devState.developerMode.enabled, false);
  assert.equal(devState.outbox.queuedCount, 0);

  // Explicit opt-in
  const optIn = await h.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
  assert.equal(optIn.ok, true);
  assert.equal(optIn.developerMode.enabled, true);
  assert.equal(optIn.outbox.queuedCount, 0);

  // Subsequent finding enters IndexedDB outbox
  await h.triggerExposureRequest({ bodyJson: { nested: { token: h.dummyToken } } });
  devState = await h.dispatchRuntime({ type: "TT_GET_DEVELOPER_STATE" });
  assert.equal(devState.outbox.queuedCount, 1);

  // Terminate and reinitialize service worker context (Test G)
  await h.bootWorker();
  const afterRestart = await h.dispatchRuntime({ type: "TT_GET_DEVELOPER_STATE" });
  assert.equal(afterRestart.developerMode.enabled, true);
  assert.equal(afterRestart.outbox.queuedCount, 1);
  assert.equal(afterRestart.outbox.pendingCount, 1);
});

test("Phase 1 Test H: duplicate prevention deduplicates identical event_id values", async () => {
  const idb = createFakeIndexedDB();
  const outbox = createOutbox({ indexedDB: idb });
  const evt = makeEvent();

  const first = await outbox.enqueue(evt);
  const second = await outbox.enqueue(evt);
  assert.equal(first.ok, true);
  assert.equal(first.duplicate, false);
  assert.equal(second.ok, true);
  assert.equal(second.duplicate, true);

  const stats = await outbox.getStats();
  assert.equal(stats.queuedCount, 1);
});

test("Phase 1 Test I: batch limits enforce 100-event cap, 16 KiB individual cap, and 256 KiB batch byte cap", async () => {
  const idb = createFakeIndexedDB();
  let clock = 1_765_000_000_000;
  const outbox = createOutbox({ indexedDB: idb, now: () => clock });

  // Verify configured default limits match Phase 1 spec
  assert.equal(DEFAULT_OUTBOX_LIMITS.maxQueuedEvents, 500);
  assert.equal(DEFAULT_OUTBOX_LIMITS.maxEventBytes, 16 * 1024);
  assert.equal(DEFAULT_OUTBOX_LIMITS.maxBatchCount, 100);
  assert.equal(DEFAULT_OUTBOX_LIMITS.maxBatchBytes, 256 * 1024);
  assert.equal(DEFAULT_OUTBOX_LIMITS.retentionMs, 7 * 24 * 60 * 60 * 1000);

  // Enqueue 120 valid events
  for (let i = 0; i < 120; i++) {
    clock += 1;
    const res = await outbox.enqueue(makeEvent(), { nowMs: clock });
    assert.equal(res.ok, true);
  }

  const batch1 = await outbox.claimBatch({ nowMs: clock + 10 });
  assert.equal(batch1.ok, true);
  assert.equal(batch1.events.length, 100);
  assert.ok(batch1.batchBytes <= 256 * 1024);

  const batch2 = await outbox.claimBatch({ nowMs: clock + 10 });
  assert.equal(batch2.ok, true);
  assert.equal(batch2.events.length, 20);

  // Test 16 KiB individual limit via custom compact maxEventBytes and 256 KiB batch byte limit
  const tightOutbox = createOutbox({
    indexedDB: createFakeIndexedDB(),
    limits: { maxEventBytes: 600, maxBatchBytes: 1500, maxBatchCount: 100 },
    now: () => clock
  });
  const normalEvt = makeEvent();
  const longHost = `${"a".repeat(50)}.${"b".repeat(50)}.${"c".repeat(50)}.${"d".repeat(50)}.${"e".repeat(50)}.example`;
  const oversized = { ...normalEvt, payload: { ...normalEvt.payload, source_origin: `https://${longHost}` } };
  const tooLargeRes = await tightOutbox.enqueue(oversized);
  assert.equal(tooLargeRes.ok, false);
  assert.equal(tooLargeRes.reason, "event_too_large");

  // Enqueue 6 normal events (~420 B each -> 3 fit in 1500 B batch)
  for (let i = 0; i < 6; i++) {
    assert.equal((await tightOutbox.enqueue(makeEvent(), { nowMs: clock + i })).ok, true);
  }
  const tightClaim = await tightOutbox.claimBatch({ nowMs: clock + 100 });
  assert.ok(tightClaim.events.length >= 2 && tightClaim.events.length < 6);
  assert.ok(new TextEncoder().encode(JSON.stringify({ events: tightClaim.events })).byteLength <= 1500);
});

test("Phase 1 Test J & K: partial ack deletes only acked IDs, and retries back off boundedly without silent eviction", async () => {
  const idb = createFakeIndexedDB();
  let nowMs = 1_765_000_000_000;
  const outbox = createOutbox({
    indexedDB: idb,
    limits: { maxAttempts: 3, baseRetryDelayMs: 1000, maxRetryDelayMs: 5000, leaseDurationMs: 2000 },
    now: () => nowMs,
    jitterFn: () => 0
  });

  const e1 = makeEvent();
  const e2 = makeEvent();
  const e3 = makeEvent();
  await outbox.enqueue(e1, { nowMs });
  await outbox.enqueue(e2, { nowMs });
  await outbox.enqueue(e3, { nowMs });

  let mode = "partial";
  const mockTransport = {
    isPaired: () => true,
    async sendBatch(events) {
      if (mode === "partial") {
        // Acknowledge e1 plus a forged non-batch UUID that must be ignored
        return {
          outcome: TransportOutcome.PARTIALLY_ACCEPTED,
          acceptedEventIds: [events[0].event_id, "00000000-0000-4000-8000-000000000000"],
          errorCode: "partial_failure"
        };
      }
      if (mode === "fail") {
        return { outcome: TransportOutcome.RETRYABLE_FAILURE, acceptedEventIds: [], errorCode: "server_503" };
      }
      throw new Error("socket_reset");
    }
  };

  const scheduledDelays = [];
  const scheduler = {
    async scheduleOnce(delay) { scheduledDelays.push(delay); },
    async clear() {}
  };
  const uploader = createOutboxUploader({ outbox, transport: mockTransport, scheduler, now: () => nowMs });

  // Attempt 1: e1 acked, e2 & e3 rescheduled
  const r1 = await uploader.flushOnce();
  assert.equal(r1.outcome, TransportOutcome.PARTIALLY_ACCEPTED);
  assert.equal(r1.acceptedCount, 1);
  assert.equal(r1.releasedCount, 2);

  let records = (await outbox.inspectAllRecords()).events;
  assert.deepEqual(records.map(r => r.event_id).sort(), [e2.event_id, e3.event_id].sort());
  assert.equal(records[0].attempt_count, 1);
  assert.equal(records[0].delivery_state, DeliveryState.PENDING);
  assert.equal(records[0].next_retry_at_ms, nowMs + 1000);
  assert.equal(scheduledDelays.length, 1);

  // Attempt 2 before backoff expires: nothing claimed
  const rEarly = await uploader.flushOnce();
  assert.equal(rEarly.acceptedCount, 0);

  // Attempt 2 & 3 after backoff -> reaches maxAttempts (3) and marks exhausted without deleting
  mode = "fail";
  nowMs += 1000;
  await uploader.flushOnce();
  nowMs += 2000;
  mode = "throw";
  await uploader.flushOnce();

  records = (await outbox.inspectAllRecords()).events;
  assert.equal(records.length, 2);
  for (const r of records) {
    assert.equal(r.attempt_count, 3);
    assert.equal(r.delivery_state, DeliveryState.EXHAUSTED);
  }
});

test("Phase 1 Test L: queue overflow rejects without silent drop and expiry removes only expired records", async () => {
  const idb = createFakeIndexedDB();
  let nowMs = 1_765_000_000_000;
  const retentionMs = 7 * 24 * 60 * 60 * 1000;
  const outbox = createOutbox({
    indexedDB: idb,
    limits: { maxQueuedEvents: 3, retentionMs, maxAttempts: 5 },
    now: () => nowMs
  });

  const e1 = makeEvent();
  const e2 = makeEvent();
  const e3 = makeEvent();
  const e4 = makeEvent();
  await outbox.enqueue(e1, { nowMs });
  await outbox.enqueue(e2, { nowMs: nowMs + 1000 });
  await outbox.enqueue(e3, { nowMs: nowMs + 2000 });

  // Simulate e2 failing retry (must NOT be evicted by retry failure or overflow)
  await outbox.releaseOrRetryEvents([e2.event_id], { errorCode: "temp_err", nowMs: nowMs + 2000 });

  const overflow = await outbox.enqueue(e4, { nowMs: nowMs + 3000 });
  assert.equal(overflow.ok, false);
  assert.equal(overflow.reason, "queue_full");
  assert.equal(overflow.overflowCount, 1);

  let stats = await outbox.getStats(nowMs + 3000);
  assert.equal(stats.queuedCount, 3);
  assert.equal(stats.overflowCount, 1);
  assert.equal(stats.isFull, true);

  const uiSummary = formatDeveloperOutboxSummary({ enabled: true }, stats);
  assert.equal(uiSummary.statusText, "Outbox full or unavailable");
  assert.match(uiSummary.overflowWarning, /Outbox capacity reached/);

  // Advance clock so ONLY e1 expires (e1 expires at nowMs + retentionMs; e2 & e3 expire later)
  const pruneTime = nowMs + retentionMs + 500;
  const pruned = await outbox.pruneExpired(pruneTime);
  assert.equal(pruned.expiredRemoved, 1);
  assert.equal(pruned.totalExpiredCount, 1);

  const remaining = (await outbox.inspectAllRecords()).events;
  assert.deepEqual(remaining.map(r => r.event_id).sort(), [e2.event_id, e3.event_id].sort());
});

test("Phase 1 Test M: unpaired or disconnected companion makes zero HTTP requests and keeps queue intact", async () => {
  const idb = createFakeIndexedDB();
  const outbox = createOutbox({ indexedDB: idb });
  const evt = makeEvent();
  await outbox.enqueue(evt);

  let fetchCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => { fetchCalls++; throw new Error("fetch must not be called"); };

  const createdAlarms = [];
  const clearedAlarms = [];
  const alarmsApi = {
    create: async (name, info) => { createdAlarms.push({ name, info }); },
    clear: async name => { clearedAlarms.push(name); return true; },
    onAlarm: { addListener: () => {} }
  };

  try {
    const scheduler = createChromeAlarmsScheduler({ alarmsApi });
    const uploader = createOutboxUploader({
      outbox,
      transport: createUnpairedCompanionTransport(),
      scheduler
    });
    const res = await uploader.flushOnce();
    assert.equal(res.ok, false);
    assert.equal(res.outcome, TransportOutcome.COMPANION_DISCONNECTED);
    assert.equal(fetchCalls, 0);
    assert.equal(createdAlarms.length, 0);
    assert.ok(clearedAlarms.includes(OUTBOX_ALARM_NAME));

    // Also test a transport that transitions to AUTH_UNAVAILABLE mid-call: attempt_count must not burn
    const authDownUploader = createOutboxUploader({
      outbox,
      transport: {
        isPaired: () => true,
        sendBatch: async () => ({ outcome: TransportOutcome.AUTH_UNAVAILABLE, acceptedEventIds: [] })
      },
      scheduler
    });
    const res2 = await authDownUploader.flushOnce();
    assert.equal(res2.outcome, TransportOutcome.AUTH_UNAVAILABLE);
    const records = (await outbox.inspectAllRecords()).events;
    assert.equal(records.length, 1);
    assert.equal(records[0].delivery_state, DeliveryState.PENDING);
    assert.equal(records[0].attempt_count, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 1 Test N: disabling Developer Mode stops queuing and confirmed opt-out clears outbox while preserving v0.1 alerts", async () => {
  const h = createWorkerHarness();
  await h.bootWorker();

  await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
  await new Promise(r => setTimeout(r, 40));
  await h.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
  await h.triggerExposureRequest({ bodyJson: { token: h.dummyToken } });

  let state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.alerts.length, 1);
  assert.equal(state.outbox.queuedCount, 1);

  // Disable first without clearing -> stops new outbox creation while preserving queued count for user choice
  await h.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: false, clearQueued: false });
  await h.triggerExposureRequest({ query: `?second=${encodeURIComponent(h.dummyToken)}` });
  state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.alerts.length, 2); // v0.1 alerts continue working
  assert.equal(state.developerMode.enabled, false);
  assert.equal(state.outbox.queuedCount, 1); // new exposure was NOT added

  // Confirm deletion of queued sanitized events -> outbox cleared, v0.1 alerts remain intact
  const clearOut = await h.dispatchRuntime({ type: "TT_CLEAR_OUTBOX" });
  assert.equal(clearOut.ok, true);
  assert.equal(clearOut.outbox.queuedCount, 0);

  state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.alerts.length, 2);
  assert.equal(state.outbox.queuedCount, 0);
});

test("Phase 1 Test O: MV3 lifecycle recovers expired in-flight leases and handles IndexedDB failures without breaking local alerts", async () => {
  // Part 1: In-flight lease recovery after worker termination/restart without duplicate delivery
  const idb = createFakeIndexedDB();
  let nowMs = 1_765_000_000_000;
  const outbox1 = createOutbox({ indexedDB: idb, limits: { leaseDurationMs: 5000 }, now: () => nowMs });
  const evt1 = makeEvent();
  const evt2 = makeEvent();
  await outbox1.enqueue(evt1, { nowMs });
  await outbox1.enqueue(evt2, { nowMs });

  const claim = await outbox1.claimBatch({ nowMs });
  assert.equal(claim.events.length, 2);
  // Partial ack before worker dies (evt1 acked, evt2 left in_flight)
  await outbox1.acknowledgeEvents([evt1.event_id], { claimId: claim.claimId, nowMs });

  // Simulate worker restart after lease expires (nowMs + 6000)
  nowMs += 6000;
  const outbox2 = createOutbox({ indexedDB: idb, limits: { leaseDurationMs: 5000 }, now: () => nowMs });
  const deliveredIds = [];
  const uploader2 = createOutboxUploader({
    outbox: outbox2,
    transport: {
      isPaired: () => true,
      async sendBatch(events) {
        deliveredIds.push(...events.map(e => e.event_id));
        return { outcome: TransportOutcome.ACCEPTED, acceptedEventIds: events.map(e => e.event_id) };
      }
    },
    now: () => nowMs
  });

  const flushRes = await uploader2.flushOnce();
  assert.equal(flushRes.ok, true);
  assert.deepEqual(deliveredIds, [evt2.event_id]); // evt1 not redelivered; evt2 recovered cleanly
  assert.equal((await outbox2.getStats(nowMs)).queuedCount, 0);

  // Part 2: IndexedDB outage during enqueue does not block or break local v0.1 alert
  const failingIdb = createFakeIndexedDB();
  failingIdb.setFailOpen(new Error("IndexedDB quota/open error"));
  const h = createWorkerHarness({
    initialLocal: { tt_developer_mode: { enabled: true, optedInAt: "2026-12-06T10:00:00.000Z" } },
    indexedDB: failingIdb
  });
  await h.bootWorker();
  await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
  await new Promise(r => setTimeout(r, 40));
  await h.triggerExposureRequest({ bodyJson: { token: h.dummyToken } });

  const state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.alerts.length, 1);
  assert.equal(state.outbox.available, false);
});

test("Phase 1 Test Q: Zero-leak audit of actual persisted IndexedDB records confirms zero raw values, hashes, bodies, cookies, or queries", async () => {
  const h = createWorkerHarness();
  await h.bootWorker();
  await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
  await new Promise(r => setTimeout(r, 40));
  await h.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });

  // Trigger exposures via query string and JSON body
  await h.triggerExposureRequest({ query: `-secret-path?access_token=${encodeURIComponent(h.dummyToken)}` });
  await h.triggerExposureRequest({ bodyJson: { payload: { auth: h.dummyToken } } });

  // Collect all 64-hex HMAC hashes from session vault so we can prove NONE entered IndexedDB
  const vault = h.sessionBacking.get("tt_fingerprint_vault")?.["1"] || {};
  const knownHashes = Object.keys(vault);
  assert.ok(knownHashes.length >= 2);

  // Inspect actual IndexedDB backing stores directly
  const dbEntry = h.indexedDB._databases.get(OUTBOX_DB_NAME);
  assert.ok(dbEntry, "Outbox IndexedDB database must exist");
  const eventRecords = [...dbEntry.stores.get("events").records.values()];
  const metaRecords = [...dbEntry.stores.get("metadata").records.values()];
  assert.equal(eventRecords.length, 2);

  const rawDump = JSON.stringify({ eventRecords, metaRecords });
  assert.equal(rawDump.includes(h.dummyToken), false);
  assert.equal(rawDump.includes("session_cookie"), false);
  assert.equal(rawDump.includes("collect-secret-path"), false);
  assert.equal(rawDump.includes("?access_token"), false);
  assert.equal(rawDump.includes("requestId"), false);
  assert.doesNotMatch(rawDump, /[a-f0-9]{64}/i);
  for (const hash of knownHashes) {
    assert.equal(rawDump.includes(hash), false);
  }
});

test("Phase 1 UI opt-in & disable flow: panel controls require explicit consent and clear queue only when confirmed", async () => {
  const byId = new Map();
  const makeNode = (tagName, id = "") => ({
    tagName: tagName.toUpperCase(),
    id,
    type: "",
    textContent: "",
    className: "",
    disabled: false,
    hidden: false,
    children: [],
    listeners: {},
    append(...items) { for (const item of items) this.children.push(item); },
    replaceChildren(...items) { this.children = [...items]; },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    async click() {
      if (this.disabled) return;
      for (const fn of this.listeners.click || []) await fn();
    }
  });
  for (const id of [
    "statusPill", "siteName", "siteHint", "enableBtn", "stopBtn",
    "rescanBtn", "clearBtn", "clearConfirm", "confirmClearBtn", "cancelClearBtn",
    "candidateCount", "alertCount", "emptyState", "emptyTitle", "emptyBody",
    "alerts", "feedbackBanner",
    "devStatusPill", "devStatusText", "devDetailText", "devOverflowBanner",
    "devStatsLine", "devToggleBtn", "devClearOutboxBtn",
    "devOptInConfirm", "confirmDevEnableBtn", "cancelDevEnableBtn",
    "devDisableConfirm", "devDisableCopy", "confirmDevClearBtn", "keepDevQueueBtn"
  ]) {
    byId.set(id, makeNode("div", id));
  }

  let devEnabled = false;
  let queuedCount = 0;
  const sent = [];
  globalThis.document = {
    getElementById: id => byId.get(id) || makeNode("div", id),
    createElement: tag => makeNode(tag)
  };
  globalThis.chrome = {
    tabs: {
      query: async () => [{ id: 1, url: "https://app.example/home" }],
      sendMessage: async () => ({ ok: true }),
      onActivated: { addListener: () => {} },
      onUpdated: { addListener: () => {} }
    },
    windows: { onFocusChanged: { addListener: () => {} } },
    permissions: { contains: async () => true, request: async () => true },
    storage: {
      local: { get: async () => ({ tt_trusted_origins: {} }) },
      onChanged: { addListener: () => {} }
    },
    runtime: {
      sendMessage: async msg => {
        sent.push(msg);
        if (msg.type === "TT_GET_STATE") {
          return {
            ok: true,
            monitored: true,
            origin: "https://app.example",
            candidateCount: 1,
            alerts: [],
            developerMode: { enabled: devEnabled, optedInAt: devEnabled ? "2026-12-06T11:00:00.000Z" : null },
            outbox: { available: true, queuedCount, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 }
          };
        }
        if (msg.type === "TT_SET_DEVELOPER_MODE") {
          devEnabled = msg.enabled;
          if (!devEnabled && msg.clearQueued) queuedCount = 0;
          return {
            ok: true,
            developerMode: { enabled: devEnabled, optedInAt: null },
            outbox: { available: true, queuedCount, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 }
          };
        }
        if (msg.type === "TT_CLEAR_OUTBOX") {
          queuedCount = 0;
          return {
            ok: true,
            outbox: { available: true, queuedCount: 0, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 }
          };
        }
        return { ok: true };
      }
    }
  };

  await import(`../ui/panel.js?devUiTest=${Date.now()}`);
  await new Promise(r => setTimeout(r, 20));

  assert.equal(byId.get("devStatusText").textContent, "Developer integration disabled");
  assert.equal(byId.get("devOptInConfirm").hidden, true);

  // Clicking Enable opens inline opt-in confirmation without enabling silently
  await byId.get("devToggleBtn").click();
  assert.equal(devEnabled, false);
  assert.equal(byId.get("devOptInConfirm").hidden, false);

  // Confirming opt-in enables Developer Mode
  await byId.get("confirmDevEnableBtn").click();
  assert.equal(devEnabled, true);
  assert.equal(byId.get("devStatusText").textContent, "Developer integration enabled; companion not connected");

  // Simulate queued event, then disable -> asks before deleting queued events
  queuedCount = 2;
  await byId.get("devToggleBtn").click();
  assert.equal(devEnabled, false);
  assert.equal(queuedCount, 2); // Not silently discarded
  assert.equal(byId.get("devDisableConfirm").hidden, false);

  // Confirming delete clears outbox
  await byId.get("confirmDevClearBtn").click();
  assert.equal(queuedCount, 0);
  assert.equal(byId.get("devStatusText").textContent, "Developer integration disabled");
});

