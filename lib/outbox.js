/**
 * TokenTrace 2.0 — IndexedDB persistent event outbox (Developer Mode only).
 * Stores strictly validated, sanitized browser.exposure.observed event envelopes.
 * Never accesses or stores raw credentials, HMAC fingerprints, cookies, or request bodies.
 */

import { MAX_EVENT_BYTES, validateBrowserExposureEvent } from "./events.js";

export const OUTBOX_DB_NAME = "tokentrace_outbox_v2";
export const OUTBOX_DB_VERSION = 1;
export const EVENTS_STORE = "events";
export const METADATA_STORE = "metadata";
const STATS_KEY = "stats";

export const DEFAULT_OUTBOX_LIMITS = Object.freeze({
  maxQueuedEvents: 500,
  maxEventBytes: MAX_EVENT_BYTES, // 16 KiB
  maxBatchCount: 100,
  maxBatchBytes: 256 * 1024, // 256 KiB
  retentionMs: 7 * 24 * 60 * 60 * 1000, // 7 days
  maxAttempts: 8,
  baseRetryDelayMs: 30 * 1000,
  maxRetryDelayMs: 30 * 60 * 1000,
  leaseDurationMs: 60 * 1000
});

export const DeliveryState = Object.freeze({
  PENDING: "pending",
  IN_FLIGHT: "in_flight",
  EXHAUSTED: "exhausted"
});

const EMPTY_STATS_DOC = Object.freeze({
  key: STATS_KEY,
  overflow_count: 0,
  expired_count: 0,
  acked_count: 0,
  last_error_code: null,
  last_updated_at: null
});

function reqToPromise(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB request failed"));
  });
}

function txDonePromise(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
  });
}

function utf8ByteLength(value) {
  return new TextEncoder().encode(JSON.stringify(value)).byteLength;
}

function defaultStatsDoc() {
  return { ...EMPTY_STATS_DOC };
}

function normalizeLimits(overrides = {}) {
  const merged = { ...DEFAULT_OUTBOX_LIMITS, ...(overrides || {}) };
  return Object.freeze({
    maxQueuedEvents: Math.max(1, Number(merged.maxQueuedEvents) || DEFAULT_OUTBOX_LIMITS.maxQueuedEvents),
    maxEventBytes: Math.max(512, Math.min(MAX_EVENT_BYTES, Number(merged.maxEventBytes) || DEFAULT_OUTBOX_LIMITS.maxEventBytes)),
    maxBatchCount: Math.max(1, Number(merged.maxBatchCount) || DEFAULT_OUTBOX_LIMITS.maxBatchCount),
    maxBatchBytes: Math.max(1024, Number(merged.maxBatchBytes) || DEFAULT_OUTBOX_LIMITS.maxBatchBytes),
    retentionMs: Math.max(1000, Number(merged.retentionMs) || DEFAULT_OUTBOX_LIMITS.retentionMs),
    maxAttempts: Math.max(1, Number(merged.maxAttempts) || DEFAULT_OUTBOX_LIMITS.maxAttempts),
    baseRetryDelayMs: Math.max(100, Number(merged.baseRetryDelayMs) || DEFAULT_OUTBOX_LIMITS.baseRetryDelayMs),
    maxRetryDelayMs: Math.max(1000, Number(merged.maxRetryDelayMs) || DEFAULT_OUTBOX_LIMITS.maxRetryDelayMs),
    leaseDurationMs: Math.max(1000, Number(merged.leaseDurationMs) || DEFAULT_OUTBOX_LIMITS.leaseDurationMs)
  });
}

function computeBackoffMs(attemptCount, limits, jitterFactor = Math.random()) {
  const exponent = Math.max(0, attemptCount - 1);
  const raw = Math.min(limits.baseRetryDelayMs * (2 ** exponent), limits.maxRetryDelayMs);
  const boundedJitter = Math.max(0, Math.min(1, Number(jitterFactor) || 0));
  const jitter = Math.round(raw * 0.15 * boundedJitter);
  return raw + jitter;
}

/**
 * Create an IndexedDB-backed outbox instance.
 * Accepts injectable `indexedDB`, `limits`, `now`, `dbName`, and `jitterFn` for deterministic testing.
 */
export function createOutbox({
  indexedDB: injectedIdb = undefined,
  limits: limitOverrides = undefined,
  now = () => Date.now(),
  dbName = OUTBOX_DB_NAME,
  jitterFn = Math.random
} = {}) {
  const limits = normalizeLimits(limitOverrides);
  const getIdb = () => (injectedIdb !== undefined ? injectedIdb : globalThis.indexedDB);

  async function openDb() {
    const idb = getIdb();
    if (!idb || typeof idb.open !== "function") {
      throw new Error("IndexedDB is unavailable in this environment.");
    }
    return await new Promise((resolve, reject) => {
      const req = idb.open(dbName, OUTBOX_DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(EVENTS_STORE)) {
          const store = db.createObjectStore(EVENTS_STORE, { keyPath: "event_id" });
          store.createIndex("delivery_state", "delivery_state", { unique: false });
          store.createIndex("queued_at_ms", "queued_at_ms", { unique: false });
          store.createIndex("next_retry_at_ms", "next_retry_at_ms", { unique: false });
        }
        if (!db.objectStoreNames.contains(METADATA_STORE)) {
          db.createObjectStore(METADATA_STORE, { keyPath: "key" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("Could not open TokenTrace outbox database."));
    });
  }

  async function withStores(storeNames, mode, worker) {
    const db = await openDb();
    try {
      const tx = db.transaction(storeNames, mode);
      const stores = {};
      for (const name of storeNames) stores[name] = tx.objectStore(name);
      const done = txDonePromise(tx);
      const result = await worker(stores, tx);
      await done;
      return result;
    } finally {
      try { db.close(); } catch {}
    }
  }

  async function readStatsDoc(metadataStore) {
    const existing = await reqToPromise(metadataStore.get(STATS_KEY));
    return existing && typeof existing === "object" ? { ...defaultStatsDoc(), ...existing } : defaultStatsDoc();
  }

  function pruneExpiredInTx(allRecords, eventsStore, statsDoc, nowMs) {
    let removed = 0;
    const remaining = [];
    for (const record of allRecords) {
      if (record && typeof record.expires_at_ms === "number" && nowMs >= record.expires_at_ms) {
        eventsStore.delete(record.event_id);
        removed++;
      } else {
        remaining.push(record);
      }
    }
    if (removed > 0) {
      statsDoc.expired_count += removed;
      statsDoc.last_updated_at = new Date(nowMs).toISOString();
    }
    return { removed, remaining };
  }

  function recoverLeasesInTx(records, eventsStore, nowMs) {
    let recovered = 0;
    for (const record of records) {
      if (
        record &&
        record.delivery_state === DeliveryState.IN_FLIGHT &&
        typeof record.lease_expires_at_ms === "number" &&
        nowMs >= record.lease_expires_at_ms
      ) {
        record.delivery_state = DeliveryState.PENDING;
        record.lease_expires_at_ms = null;
        record.claim_id = null;
        eventsStore.put(record);
        recovered++;
      }
    }
    return recovered;
  }

  async function enqueue(event, options = {}) {
    const validation = validateBrowserExposureEvent(event);
    if (!validation.ok) {
      return { ok: false, reason: "invalid_event", error: validation.errors.join("; ") };
    }
    let eventBytes;
    try {
      eventBytes = utf8ByteLength(event);
    } catch {
      return { ok: false, reason: "invalid_event", error: "Event is not serializable." };
    }
    if (eventBytes > limits.maxEventBytes) {
      return { ok: false, reason: "event_too_large", error: `Event size ${eventBytes} exceeds limit ${limits.maxEventBytes}.` };
    }

    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();
    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const [allRecords, statsDoc] = await Promise.all([
          reqToPromise(events.getAll()),
          readStatsDoc(metadata)
        ]);
        const { remaining } = pruneExpiredInTx(allRecords, events, statsDoc, nowMs);

        if (remaining.some(r => r.event_id === event.event_id)) {
          await reqToPromise(metadata.put(statsDoc));
          return { ok: true, duplicate: true, event_id: event.event_id };
        }

        if (remaining.length >= limits.maxQueuedEvents) {
          statsDoc.overflow_count += 1;
          statsDoc.last_error_code = "queue_full";
          statsDoc.last_updated_at = new Date(nowMs).toISOString();
          await reqToPromise(metadata.put(statsDoc));
          return {
            ok: false,
            reason: "queue_full",
            overflowCount: statsDoc.overflow_count,
            queuedCount: remaining.length
          };
        }

        const record = {
          event_id: event.event_id,
          event: structuredClone(event),
          size_bytes: eventBytes,
          queued_at: new Date(nowMs).toISOString(),
          queued_at_ms: nowMs,
          expires_at_ms: nowMs + limits.retentionMs,
          attempt_count: 0,
          next_retry_at_ms: nowMs,
          delivery_state: DeliveryState.PENDING,
          lease_expires_at_ms: null,
          claim_id: null,
          last_error_code: null
        };

        await reqToPromise(events.put(record));
        statsDoc.last_updated_at = new Date(nowMs).toISOString();
        await reqToPromise(metadata.put(statsDoc));
        return {
          ok: true,
          duplicate: false,
          event_id: event.event_id,
          queuedCount: remaining.length + 1
        };
      });
    } catch (error) {
      return {
        ok: false,
        reason: "outbox_unavailable",
        error: String(error?.message || error).slice(0, 160)
      };
    }
  }

  async function pruneExpired(nowMs = now()) {
    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const [allRecords, statsDoc] = await Promise.all([
          reqToPromise(events.getAll()),
          readStatsDoc(metadata)
        ]);
        const { removed } = pruneExpiredInTx(allRecords, events, statsDoc, nowMs);
        await reqToPromise(metadata.put(statsDoc));
        return { ok: true, expiredRemoved: removed, totalExpiredCount: statsDoc.expired_count };
      });
    } catch (error) {
      return { ok: false, expiredRemoved: 0, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function recoverExpiredLeases(nowMs = now()) {
    try {
      return await withStores([EVENTS_STORE], "readwrite", async ({ events }) => {
        const allRecords = await reqToPromise(events.getAll());
        const recoveredCount = recoverLeasesInTx(allRecords, events, nowMs);
        return { ok: true, recoveredCount };
      });
    } catch (error) {
      return { ok: false, recoveredCount: 0, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function getPendingEvents(options = {}) {
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();
    const includeFutureRetries = Boolean(options.includeFutureRetries);
    try {
      return await withStores([EVENTS_STORE], "readonly", async ({ events }) => {
        const allRecords = await reqToPromise(events.getAll());
        return allRecords
          .filter(r =>
            r &&
            r.delivery_state === DeliveryState.PENDING &&
            nowMs < r.expires_at_ms &&
            (includeFutureRetries || r.next_retry_at_ms <= nowMs)
          )
          .sort((a, b) => a.queued_at_ms - b.queued_at_ms)
          .map(r => structuredClone(r));
      });
    } catch {
      return [];
    }
  }

  async function claimBatch(options = {}) {
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();
    const maxCount = Math.max(1, Math.min(limits.maxBatchCount, Number(options.maxCount) || limits.maxBatchCount));
    const maxBytes = Math.max(512, Math.min(limits.maxBatchBytes, Number(options.maxBytes) || limits.maxBatchBytes));
    const leaseMs = Math.max(1000, Number(options.leaseDurationMs) || limits.leaseDurationMs);

    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const [allRecords, statsDoc] = await Promise.all([
          reqToPromise(events.getAll()),
          readStatsDoc(metadata)
        ]);
        const { remaining } = pruneExpiredInTx(allRecords, events, statsDoc, nowMs);
        recoverLeasesInTx(remaining, events, nowMs);

        const eligible = remaining
          .filter(r =>
            r &&
            r.delivery_state === DeliveryState.PENDING &&
            r.next_retry_at_ms <= nowMs &&
            r.attempt_count < limits.maxAttempts &&
            r.size_bytes <= limits.maxEventBytes
          )
          .sort((a, b) => a.queued_at_ms - b.queued_at_ms);

        const claimId = crypto.randomUUID();
        const selectedEvents = [];
        const selectedIds = [];
        let estimatedBytes = 13; // {"events":[]}

        for (const record of eligible) {
          if (selectedEvents.length >= maxCount) break;
          const separatorBytes = selectedEvents.length > 0 ? 1 : 0;
          if (estimatedBytes + separatorBytes + record.size_bytes > maxBytes) continue;

          const candidateBatch = [...selectedEvents, record.event];
          const actualBytes = utf8ByteLength({ events: candidateBatch });
          if (actualBytes > maxBytes) continue;

          estimatedBytes = actualBytes;
          record.delivery_state = DeliveryState.IN_FLIGHT;
          record.claim_id = claimId;
          record.lease_expires_at_ms = nowMs + leaseMs;
          await reqToPromise(events.put(record));
          selectedEvents.push(structuredClone(record.event));
          selectedIds.push(record.event_id);
        }

        await reqToPromise(metadata.put(statsDoc));
        return {
          ok: true,
          claimId,
          events: selectedEvents,
          claimedIds: selectedIds,
          batchBytes: selectedEvents.length ? estimatedBytes : 0
        };
      });
    } catch (error) {
      return {
        ok: false,
        claimId: null,
        events: [],
        claimedIds: [],
        batchBytes: 0,
        error: String(error?.message || error).slice(0, 160)
      };
    }
  }

  async function acknowledgeEvents(eventIds, options = {}) {
    const ids = [...new Set(Array.isArray(eventIds) ? eventIds.filter(id => typeof id === "string" && id) : [])];
    if (ids.length === 0) return { ok: true, ackedCount: 0 };
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();

    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const statsDoc = await readStatsDoc(metadata);
        let ackedCount = 0;
        for (const id of ids) {
          const existing = await reqToPromise(events.get(id));
          if (!existing) continue;
          if (options.claimId && existing.claim_id && existing.claim_id !== options.claimId) continue;
          await reqToPromise(events.delete(id));
          ackedCount++;
        }
        statsDoc.acked_count += ackedCount;
        statsDoc.last_updated_at = new Date(nowMs).toISOString();
        await reqToPromise(metadata.put(statsDoc));
        return { ok: true, ackedCount };
      });
    } catch (error) {
      return { ok: false, ackedCount: 0, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function releaseClaims(eventIds, options = {}) {
    const ids = [...new Set(Array.isArray(eventIds) ? eventIds.filter(id => typeof id === "string" && id) : [])];
    if (ids.length === 0) return { ok: true, releasedCount: 0 };
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();

    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const statsDoc = await readStatsDoc(metadata);
        let releasedCount = 0;
        for (const id of ids) {
          const record = await reqToPromise(events.get(id));
          if (!record) continue;
          record.delivery_state = DeliveryState.PENDING;
          record.lease_expires_at_ms = null;
          record.claim_id = null;
          record.next_retry_at_ms = Math.min(record.next_retry_at_ms || nowMs, nowMs);
          if (options.errorCode) record.last_error_code = String(options.errorCode).slice(0, 64);
          await reqToPromise(events.put(record));
          releasedCount++;
        }
        if (options.errorCode) statsDoc.last_error_code = String(options.errorCode).slice(0, 64);
        statsDoc.last_updated_at = new Date(nowMs).toISOString();
        await reqToPromise(metadata.put(statsDoc));
        return { ok: true, releasedCount };
      });
    } catch (error) {
      return { ok: false, releasedCount: 0, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function releaseOrRetryEvents(eventIds, options = {}) {
    const ids = [...new Set(Array.isArray(eventIds) ? eventIds.filter(id => typeof id === "string" && id) : [])];
    if (ids.length === 0) return { ok: true, updatedCount: 0 };
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();
    const permanent = Boolean(options.permanent);
    const errorCode = String(options.errorCode || "delivery_failed").slice(0, 64);

    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        const statsDoc = await readStatsDoc(metadata);
        let updatedCount = 0;
        for (const id of ids) {
          const record = await reqToPromise(events.get(id));
          if (!record) continue;
          record.attempt_count = (Number(record.attempt_count) || 0) + 1;
          record.lease_expires_at_ms = null;
          record.claim_id = null;
          record.last_error_code = errorCode;

          if (permanent || record.attempt_count >= limits.maxAttempts) {
            record.delivery_state = DeliveryState.EXHAUSTED;
            record.next_retry_at_ms = Number.MAX_SAFE_INTEGER;
          } else {
            record.delivery_state = DeliveryState.PENDING;
            record.next_retry_at_ms = nowMs + computeBackoffMs(record.attempt_count, limits, jitterFn());
          }
          await reqToPromise(events.put(record));
          updatedCount++;
        }
        statsDoc.last_error_code = errorCode;
        statsDoc.last_updated_at = new Date(nowMs).toISOString();
        await reqToPromise(metadata.put(statsDoc));
        return { ok: true, updatedCount };
      });
    } catch (error) {
      return { ok: false, updatedCount: 0, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function clearAll(options = {}) {
    const nowMs = typeof options.nowMs === "number" ? options.nowMs : now();
    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readwrite", async ({ events, metadata }) => {
        await reqToPromise(events.clear());
        const resetStats = {
          ...defaultStatsDoc(),
          last_updated_at: new Date(nowMs).toISOString()
        };
        await reqToPromise(metadata.put(resetStats));
        return { ok: true };
      });
    } catch (error) {
      return { ok: false, error: String(error?.message || error).slice(0, 160) };
    }
  }

  async function getStats(nowMs = now()) {
    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readonly", async ({ events, metadata }) => {
        const [allRecords, statsDoc] = await Promise.all([
          reqToPromise(events.getAll()),
          readStatsDoc(metadata)
        ]);
        let pendingCount = 0;
        let inFlightCount = 0;
        let exhaustedCount = 0;
        let expiredPendingPruneCount = 0;
        let totalBytes = 0;
        let activeCount = 0;

        for (const r of allRecords) {
          if (!r) continue;
          if (typeof r.expires_at_ms === "number" && nowMs >= r.expires_at_ms) {
            expiredPendingPruneCount++;
            continue;
          }
          activeCount++;
          totalBytes += Number(r.size_bytes) || 0;
          if (r.delivery_state === DeliveryState.IN_FLIGHT) inFlightCount++;
          else if (r.delivery_state === DeliveryState.EXHAUSTED) exhaustedCount++;
          else pendingCount++;
        }

        return {
          available: true,
          queuedCount: activeCount,
          pendingCount,
          inFlightCount,
          exhaustedCount,
          overflowCount: Number(statsDoc.overflow_count) || 0,
          expiredCount: (Number(statsDoc.expired_count) || 0) + expiredPendingPruneCount,
          ackedCount: Number(statsDoc.acked_count) || 0,
          isFull: activeCount >= limits.maxQueuedEvents,
          totalBytes,
          lastErrorCode: statsDoc.last_error_code || null,
          maxQueuedEvents: limits.maxQueuedEvents
        };
      });
    } catch (error) {
      return {
        available: false,
        queuedCount: 0,
        pendingCount: 0,
        inFlightCount: 0,
        exhaustedCount: 0,
        overflowCount: 0,
        expiredCount: 0,
        ackedCount: 0,
        isFull: false,
        totalBytes: 0,
        lastErrorCode: "outbox_unavailable",
        error: String(error?.message || error).slice(0, 160),
        maxQueuedEvents: limits.maxQueuedEvents
      };
    }
  }

  async function inspectAllRecords() {
    try {
      return await withStores([EVENTS_STORE, METADATA_STORE], "readonly", async ({ events, metadata }) => {
        const [eventRecords, metaRecords] = await Promise.all([
          reqToPromise(events.getAll()),
          reqToPromise(metadata.getAll())
        ]);
        return {
          ok: true,
          events: structuredClone(eventRecords),
          metadata: structuredClone(metaRecords)
        };
      });
    } catch (error) {
      return { ok: false, events: [], metadata: [], error: String(error?.message || error).slice(0, 160) };
    }
  }

  return {
    limits,
    enqueue,
    pruneExpired,
    recoverExpiredLeases,
    getPendingEvents,
    claimBatch,
    acknowledgeEvents,
    releaseClaims,
    releaseOrRetryEvents,
    clearAll,
    getStats,
    inspectAllRecords
  };
}

