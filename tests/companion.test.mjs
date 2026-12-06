import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import { OUTBOX_DB_NAME } from "../lib/outbox.js";
import {
  EXTENSION_CLIENT_HEADER,
  TransportOutcome,
  createHttpCompanionTransport,
  validateCompanionBaseUrl
} from "../lib/uploader.js";
import { formatDeveloperOutboxSummary } from "../ui/panel-helpers.js";

function createFakeIndexedDB() {
  const databases = new Map();
  function makeRequest(executor) {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    queueMicrotask(() => executor(req));
    return req;
  }
  return {
    _databases: databases,
    open(name, version = 1) {
      const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
      queueMicrotask(() => {
        let dbState = databases.get(name);
        const isNew = !dbState;
        if (isNew) {
          dbState = { name, version, stores: new Map() };
          databases.set(name, dbState);
        }
        const db = {
          name,
          version: dbState.version,
          objectStoreNames: { contains: storeName => dbState.stores.has(storeName) },
          createObjectStore(storeName, { keyPath = "id" } = {}) {
            if (!dbState.stores.has(storeName)) dbState.stores.set(storeName, { keyPath, records: new Map(), indexes: new Map() });
            return { createIndex: () => {} };
          },
          transaction(storeNames, mode = "readonly") {
            const tx = { mode, error: null, oncomplete: null, onerror: null, onabort: null, _pending: 0 };
            const settleCheck = () => queueMicrotask(() => { if (tx._pending === 0 && tx.oncomplete) tx.oncomplete({ target: tx }); });
            const scheduleOp = fn => {
              tx._pending++;
              return makeRequest(opReq => {
                opReq.result = fn();
                tx._pending--;
                if (opReq.onsuccess) opReq.onsuccess({ target: opReq });
                settleCheck();
              });
            };
            tx.objectStore = storeName => {
              const store = dbState.stores.get(storeName);
              return {
                get: key => scheduleOp(() => structuredClone(store.records.get(key))),
                getAll: () => scheduleOp(() => [...store.records.values()].map(v => structuredClone(v))),
                put: value => scheduleOp(() => {
                  const c = structuredClone(value);
                  store.records.set(c[store.keyPath], c);
                  return c[store.keyPath];
                }),
                delete: key => scheduleOp(() => { store.records.delete(key); }),
                clear: () => scheduleOp(() => { store.records.clear(); })
              };
            };
            queueMicrotask(settleCheck);
            return tx;
          },
          close() {}
        };
        req.result = db;
        if (isNew && req.onupgradeneeded) req.onupgradeneeded({ target: req });
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }
  };
}

function createPhase2WorkerHarness({ fetchMock } = {}) {
  const sessionBacking = new Map();
  const localBacking = new Map();
  const runtimeListeners = [];
  const beforeRequestListeners = [];
  const tabsMap = new Map([[1, { id: 1, url: "https://app.example/dashboard" }]]);
  const extId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const dummyToken = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";
  let hasLoopbackPermission = false;
  const indexedDB = createFakeIndexedDB();

  const makeArea = backing => ({
    backing,
    get: async keys => {
      if (keys === null || keys === undefined) return Object.fromEntries(backing.entries());
      const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
      const out = {};
      for (const k of list) if (backing.has(k)) out[k] = structuredClone(backing.get(k));
      return out;
    },
    set: async items => { for (const [k, v] of Object.entries(items)) backing.set(k, structuredClone(v)); },
    remove: async keys => { for (const k of (Array.isArray(keys) ? keys : [keys])) backing.delete(k); },
    clear: async () => backing.clear()
  });

  const panelSender = { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
  const tabSender = { id: extId, tab: { id: 1 }, url: "https://app.example/dashboard", frameId: 0 };
  let bootCount = 0;

  async function bootWorker() {
    bootCount++;
    runtimeListeners.length = 0;
    beforeRequestListeners.length = 0;
    globalThis.indexedDB = indexedDB;
    globalThis.fetch = fetchMock;
    globalThis.chrome = {
      storage: {
        session: makeArea(sessionBacking),
        local: makeArea(localBacking),
        onChanged: { addListener: () => {} }
      },
      permissions: {
        contains: async ({ origins }) => {
          if (origins.includes("http://127.0.0.1/*")) return hasLoopbackPermission;
          return true;
        },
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
            return { get length() { return m.size; }, key: i => [...m.keys()][i] ?? null, getItem: k => m.get(k) ?? null };
          };
          const sandbox = {
            location: { protocol: "https:", origin: "https://app.example" },
            document: { cookie: "", hidden: false, addEventListener: () => {} },
            localStorage: mkStorage([["access_token", dummyToken]]),
            sessionStorage: mkStorage([]),
            crypto: globalThis.crypto,
            TextEncoder, TextDecoder, Uint8Array, btoa, atob, URL, Set, Map, Array, String, Boolean, Math,
            setInterval: () => 1, clearInterval: () => {}, addEventListener: () => {},
            chrome: {
              runtime: {
                sendMessage: msg => dispatchRuntime(msg, { ...tabSender, tab: { id: target.tabId } }),
                onMessage: { addListener: () => {} }
              }
            }
          };
          sandbox.window = sandbox; sandbox.top = sandbox; sandbox.globalThis = sandbox;
          vm.runInNewContext(scannerSource, sandbox);
          return [{ result: null }];
        }
      },
      sidePanel: { open: async () => {} },
      action: { onClicked: { addListener: () => {} } },
      alarms: { create: async () => {}, clear: async () => true, onAlarm: { addListener: () => {} } },
      webRequest: {
        onBeforeRequest: {
          hasListener: fn => beforeRequestListeners.includes(fn),
          addListener: fn => { if (!beforeRequestListeners.includes(fn)) beforeRequestListeners.push(fn); },
          removeListener: () => {}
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
    await import(`../background/service-worker.js?p2=${Date.now()}-${bootCount}`);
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

  async function triggerExposure(pathSuffix = "") {
    beforeRequestListeners[0]({
      requestId: `req-${Date.now()}-${Math.random()}`,
      tabId: 1,
      frameId: 0,
      initiator: "https://app.example",
      method: "POST",
      url: `https://collector.example/collect${pathSuffix}`,
      requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ token: dummyToken })).buffer }] }
    });
    await new Promise(r => setTimeout(r, 70));
  }

  return {
    indexedDB,
    sessionBacking,
    localBacking,
    setLoopbackPermission: val => { hasLoopbackPermission = val; },
    bootWorker,
    dispatchRuntime,
    triggerExposure
  };
}

test("Phase 2 URL guard rejects non-loopback, 0.0.0.0, https, and path companion URLs", () => {
  assert.equal(validateCompanionBaseUrl("http://127.0.0.1:8765"), "http://127.0.0.1:8765");
  for (const bad of [
    "http://0.0.0.0:8765",
    "http://localhost:8765",
    "https://127.0.0.1:8765",
    "http://127.0.0.1:8765/api",
    "http://127.0.0.1",
    "http://192.168.1.5:8765"
  ]) {
    assert.equal(validateCompanionBaseUrl(bad), null);
  }
});

test("Phase 2 Test P & Check 3: pairing, SW restart recovery, partial ack, offline queue retention, expiry, and disconnect", async () => {
  const origFetch = globalThis.fetch;
  let serverMode = "online";
  let partialOnce = false;
  const fetchCalls = [];
  const bearerToken = "tt_live_session_secret_token_abc123456";

  const fetchMock = async (url, init = {}) => {
    fetchCalls.push({ url, init });
    if (serverMode === "offline") {
      throw new Error("ECONNREFUSED");
    }
    if (url.endsWith("/api/v1/pair")) {
      const body = JSON.parse(init.body);
      assert.equal(init.headers["X-TokenTrace-Client"], EXTENSION_CLIENT_HEADER);
      assert.equal(body.pairing_code, "ABCD-EFGH");
      return {
        ok: true,
        status: 200,
        json: async () => ({
          session_id: "sess-1",
          access_token: bearerToken,
          token_type: "bearer",
          expires_at: "2099-12-06T20:00:00Z"
        })
      };
    }
    if (url.endsWith("/api/v1/browser-observations/batch")) {
      assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
      assert.equal(init.headers["X-TokenTrace-Client"], EXTENSION_CLIENT_HEADER);
      const { events } = JSON.parse(init.body);
      if (serverMode === "unauthorized") {
        return { ok: false, status: 401, json: async () => ({ errorCode: "invalid_or_expired_token" }) };
      }
      if (partialOnce) {
        partialOnce = false;
        return {
          ok: true,
          status: 207,
          json: async () => ({
            outcome: TransportOutcome.PARTIALLY_ACCEPTED,
            acceptedEventIds: [events[0].event_id],
            errorCode: "partial_rejection"
          })
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          outcome: TransportOutcome.ACCEPTED,
          acceptedEventIds: events.map(e => e.event_id),
          errorCode: null
        })
      };
    }
    if (url.endsWith("/api/v1/pairing/revoke")) {
      return { ok: true, status: 200, json: async () => ({ revoked: true }) };
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  };

  try {
    const h = createPhase2WorkerHarness({ fetchMock });
    await h.bootWorker();
    await h.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
    await new Promise(r => setTimeout(r, 40));
    await h.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });

    // Pairing without loopback permission fails safely
    const noPerm = await h.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    assert.equal(noPerm.ok, false);

    // Grant loopback permission and pair
    h.setLoopbackPermission(true);
    const paired = await h.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    assert.equal(paired.ok, true);
    assert.equal(paired.companion.connected, true);

    // Token must live ONLY in chrome.storage.session, NEVER chrome.storage.local or UI state responses
    assert.equal(JSON.stringify(paired).includes(bearerToken), false);
    assert.equal(JSON.stringify([...h.localBacking.entries()]).includes(bearerToken), false);
    assert.equal(h.sessionBacking.get("tt_companion_session")?.token, bearerToken);

    // Test P: Companion goes offline -> detection keeps working and outbox keeps queued events
    serverMode = "offline";
    await h.triggerExposure();
    await h.triggerExposure();
    let state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
    assert.equal(state.alerts.length, 2);
    assert.equal(state.outbox.queuedCount, 2);
    assert.equal(JSON.stringify(state).includes(bearerToken), false);

    // Check 3: Restart worker while paired -> recovers token from session storage and auto-flushes partial ack on startup
    serverMode = "online";
    partialOnce = true;
    const realNow = Date.now;
    Date.now = () => realNow() + 60_000;
    try {
      await h.bootWorker();
      await new Promise(r => setTimeout(r, 40));
      const afterBoot = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
      assert.equal(afterBoot.companion.connected, true);
      assert.equal(afterBoot.outbox.queuedCount, 1);

      // Advance clock past exponential backoff + jitter (60s..69s) so remaining event drains cleanly
      Date.now = () => realNow() + 150_000;
      const flushAll = await h.dispatchRuntime({ type: "TT_FLUSH_OUTBOX" });
      assert.equal(flushAll.flush.acceptedCount, 1);
      assert.equal(flushAll.outbox.queuedCount, 0);
    } finally {
      Date.now = realNow;
    }

    // Verify 401 expires session cleanly without losing newly queued events
    serverMode = "unauthorized";
    const transport = createHttpCompanionTransport({
      getSession: async () => h.sessionBacking.get("tt_companion_session"),
      onAuthInvalid: async () => {
        await h.bootWorker();
      },
      fetchImpl: fetchMock
    });
    assert.equal(await transport.isPaired(), true);
    await h.triggerExposure();
    state = await h.dispatchRuntime({ type: "TT_GET_STATE", tabId: 1 });
    assert.equal(state.companion.status, "expired");
    assert.equal(state.outbox.queuedCount, 1);
    const expiredSummary = formatDeveloperOutboxSummary(state.developerMode, state.outbox, state.companion);
    assert.equal(expiredSummary.companionText, "Session expired");

    // Re-pair and disconnect -> revokes backend session, clears session token, preserves queued events
    serverMode = "online";
    const h2 = createPhase2WorkerHarness({ fetchMock });
    h2.setLoopbackPermission(true);
    await h2.bootWorker();
    await h2.dispatchRuntime({ type: "TT_START_MONITORING", tabId: 1, origin: "https://app.example" });
    await new Promise(r => setTimeout(r, 40));
    await h2.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    await h2.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    serverMode = "offline";
    await h2.triggerExposure();
    serverMode = "online";
    const disc = await h2.dispatchRuntime({ type: "TT_DISCONNECT_COMPANION" });
    assert.equal(disc.ok, true);
    assert.equal(disc.companion.status, "disconnected");
    assert.equal(h2.sessionBacking.get("tt_companion_session"), undefined);
    const dbEntry = h2.indexedDB._databases.get(OUTBOX_DB_NAME);
    assert.equal(dbEntry.stores.get("events").records.size, 1);

    // Phase 3 sensor control messages route through authenticated companion transport only
    let sensorCalls = 0;
    const h3 = createPhase2WorkerHarness({
      fetchMock: async (url, init = {}) => {
        if (url.endsWith("/api/v1/pair")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_id: "sess-s",
              access_token: bearerToken,
              token_type: "bearer",
              expires_at: "2099-12-06T20:00:00Z"
            })
          };
        }
        if (url.includes("/api/v1/network-sensor/")) {
          sensorCalls++;
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              docker_ready: true,
              zeek_ready: true,
              sensor_state: "running",
              capture_scope: "docker_visible_traffic",
              total_observations: 3
            })
          };
        }
        return { ok: true, status: 200, json: async () => ({ acceptedEventIds: [] }) };
      }
    });
    h3.setLoopbackPermission(true);
    await h3.bootWorker();
    await h3.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    await h3.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    const sRes = await h3.dispatchRuntime({ type: "TT_GET_NETWORK_SENSOR_STATUS" });
    assert.equal(sRes.ok, true);
    assert.equal(sRes.sensor.sensor_state, "running");
    assert.equal(sRes.sensor.capture_scope, "docker_visible_traffic");
    assert.equal(sensorCalls, 1);

    // Phase 4 correlation + timeline messages route through authenticated companion transport
    // and Personal Mode stays completely unaffected when Developer Mode is disabled.
    const h4 = createPhase2WorkerHarness({
      fetchMock: async (url, init = {}) => {
        if (url.endsWith("/api/v1/pair")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_id: "sess-c",
              access_token: bearerToken,
              token_type: "bearer",
              expires_at: "2099-12-06T20:00:00Z"
            })
          };
        }
        if (url.endsWith("/api/v1/correlations/run")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              evaluated_count: 1,
              counts_by_outcome: { outside_capture_scope: 1 }
            })
          };
        }
        if (url.includes("/api/v1/timeline")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              total: 1,
              items: [
                {
                  entry_type: "browser_exposure",
                  event_id: "11111111-1111-4111-8111-111111111111",
                  correlation: {
                    outcome: "ambiguous",
                    capture_scope: "container_originated_traffic",
                    evidence_status: "active",
                    candidates_truncated: true,
                    candidate_count: 25,
                    candidate_run_ids: ["run-A", "run-B"],
                    candidate_zeek_uids: ["Ca1", "Cb1"]
                  }
                }
              ]
            })
          };
        }
        return { ok: true, status: 200, json: async () => ({ acceptedEventIds: [] }) };
      }
    });
    h4.setLoopbackPermission(true);
    await h4.bootWorker();
    const deniedBeforeOptIn = await h4.dispatchRuntime({ type: "TT_GET_TIMELINE" });
    assert.equal(deniedBeforeOptIn.ok, false);
    assert.match(deniedBeforeOptIn.error, /Developer Mode is disabled/);

    await h4.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    await h4.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    const corrRes = await h4.dispatchRuntime({ type: "TT_RUN_CORRELATION", timeWindowSeconds: 10 });
    assert.equal(corrRes.ok, true);
    assert.equal(corrRes.result.evaluated_count, 1);
    assert.equal(corrRes.timeline.total, 1);
    assert.equal(corrRes.timeline.items[0].correlation.outcome, "ambiguous");
    assert.equal(corrRes.timeline.items[0].correlation.candidates_truncated, true);
    assert.deepEqual(corrRes.timeline.items[0].correlation.candidate_run_ids, ["run-A", "run-B"]);

    // Phase 5 Exposure Replay Lab SW transport routes + Personal Mode gating
    const h5 = createPhase2WorkerHarness({
      fetchMock: async (url, init = {}) => {
        if (url.endsWith("/api/v1/pair")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_id: "sess-lab",
              access_token: bearerToken,
              token_type: "bearer",
              expires_at: "2099-12-06T20:00:00Z"
            })
          };
        }
        if (url.endsWith("/api/v1/lab/session") || url.endsWith("/api/v1/lab/replay-docker") || url.endsWith("/api/v1/lab/cleanup")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              lab_session: { lab_session_id: "11111111-1111-4111-8111-111111111111", track_b_observations: 3 },
              lingering_containers: []
            })
          };
        }
        if (url.includes("/api/v1/timeline")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              total: 0,
              items: [],
              lab_investigation: {
                lab_session: { lab_session_id: "11111111-1111-4111-8111-111111111111" },
                evidence_availability: { cross_source_correlation_verified: false }
              }
            })
          };
        }
        return { ok: true, status: 200, json: async () => ({ acceptedEventIds: [] }) };
      }
    });
    h5.setLoopbackPermission(true);
    await h5.bootWorker();
    const deniedLab = await h5.dispatchRuntime({ type: "TT_RUN_DOCKER_REPLAY" });
    assert.equal(deniedLab.ok, false);
    assert.match(deniedLab.error, /Developer Mode is disabled/);

    await h5.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    await h5.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    const replayRes = await h5.dispatchRuntime({ type: "TT_RUN_DOCKER_REPLAY" });
    assert.equal(replayRes.ok, true);
    assert.equal(replayRes.lab.lab_session.track_b_observations, 3);
    assert.equal(replayRes.timeline.lab_investigation.evidence_availability.cross_source_correlation_verified, false);

    // Phase 6 Opt-In Gemini Copilot SW transport + consent gating + Personal Mode independence
    const eventUuid = "22222222-2222-4222-8222-222222222222";
    const previewDigest = "a".repeat(64);
    const h6 = createPhase2WorkerHarness({
      fetchMock: async (url, init = {}) => {
        if (url.endsWith("/api/v1/pair")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_id: "sess-ai",
              access_token: bearerToken,
              token_type: "bearer",
              expires_at: "2099-12-06T20:00:00Z"
            })
          };
        }
        if (url.endsWith("/api/v1/ai/status")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({ enabled: true, api_key_configured: true, ready: true, model_name: "gemini-2.5-flash" })
          };
        }
        if (url.endsWith("/api/v1/ai/preview")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              browser_event_id: eventUuid,
              deterministic_outcome: "outside_capture_scope",
              capture_scope: "windows_host_outside_capture_scope",
              preview_digest: previewDigest,
              allowed_evidence_ids: [eventUuid],
              gemini_status: { enabled: true, api_key_configured: true, ready: true, model_name: "gemini-2.5-flash" }
            })
          };
        }
        if (url.endsWith("/api/v1/ai/analyze")) {
          assert.equal(init.headers.Authorization, `Bearer ${bearerToken}`);
          const body = JSON.parse(init.body);
          assert.equal(body.consent_granted, true);
          assert.equal(body.preview_digest, previewDigest);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              analysis_id: "33333333-3333-4333-8333-333333333333",
              browser_event_id: eventUuid,
              model_name: "gemini-2.5-flash",
              interpretation: {
                summary: "Safe plain-language summary.",
                evidence_assessment: "outside_docker_capture_scope",
                uncertainty_notes: [],
                recommended_next_steps: [],
                cited_evidence_ids: [eventUuid]
              }
            })
          };
        }
        return { ok: true, status: 200, json: async () => ({ acceptedEventIds: [] }) };
      }
    });
    h6.setLoopbackPermission(true);
    await h6.bootWorker();
    const aiDenied = await h6.dispatchRuntime({ type: "TT_PREVIEW_AI_ANALYSIS", browserEventId: eventUuid });
    assert.equal(aiDenied.ok, false);
    assert.match(aiDenied.error, /Developer Mode is disabled/);

    await h6.dispatchRuntime({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    await h6.dispatchRuntime({ type: "TT_PAIR_COMPANION", pairingCode: "ABCD-EFGH" });
    const aiPrev = await h6.dispatchRuntime({ type: "TT_PREVIEW_AI_ANALYSIS", browserEventId: eventUuid });
    assert.equal(aiPrev.ok, true);
    assert.equal(aiPrev.preview.preview_digest, previewDigest);

    const aiConsentBlocked = await h6.dispatchRuntime({
      type: "TT_RUN_AI_ANALYSIS",
      browserEventId: eventUuid,
      previewDigest,
      consentGranted: false
    });
    assert.equal(aiConsentBlocked.ok, false);

    const aiDone = await h6.dispatchRuntime({
      type: "TT_RUN_AI_ANALYSIS",
      browserEventId: eventUuid,
      previewDigest,
      consentGranted: true
    });
    assert.equal(aiDone.ok, true);
    assert.equal(aiDone.analysis.interpretation.evidence_assessment, "outside_docker_capture_scope");
    assert.deepEqual(aiDone.analysis.interpretation.cited_evidence_ids, [eventUuid]);

    // Phase 7 Trust Grant + Revocation round-trip in background service worker
    const trustGrant = await h6.dispatchRuntime({
      type: "TT_TRUST_DESTINATION",
      sourceOrigin: "https://app.example",
      destinationOrigin: "https://partner.example"
    });
    assert.equal(trustGrant.ok, true);
    assert.deepEqual(h6.localBacking.get("tt_trusted_origins"), {
      "https://app.example": ["https://partner.example"]
    });
    const trustRevoke = await h6.dispatchRuntime({
      type: "TT_REVOKE_TRUST_DESTINATION",
      sourceOrigin: "https://app.example",
      destinationOrigin: "https://partner.example"
    });
    assert.equal(trustRevoke.ok, true);
    assert.deepEqual(h6.localBacking.get("tt_trusted_origins"), {});
  } finally {
    globalThis.fetch = origFetch;
  }
});
