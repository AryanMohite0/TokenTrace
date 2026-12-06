/**
 * TokenTrace 2.0 — Batch uploader orchestration, transport abstraction, and scheduler.
 * Supports unpaired Phase 1 mode and authenticated loopback HTTP companion transport in Phase 2.
 */

export const OUTBOX_ALARM_NAME = "tt_outbox_flush";
export const DEFAULT_COMPANION_URL = "http://127.0.0.1:8765";
export const EXTENSION_CLIENT_HEADER = "tokentrace-extension/2.0.0";
const MIN_ALARM_DELAY_MINUTES = 1; // Compatible with Chrome >= 116

export const TransportOutcome = Object.freeze({
  ACCEPTED: "accepted",
  PARTIALLY_ACCEPTED: "partially_accepted",
  RETRYABLE_FAILURE: "retryable_failure",
  PERMANENT_REJECTION: "permanent_rejection",
  COMPANION_DISCONNECTED: "companion_disconnected",
  AUTH_UNAVAILABLE: "auth_unavailable"
});

/**
 * Validate that a companion URL targets IPv4 loopback 127.0.0.1 over HTTP only.
 */
export function validateCompanionBaseUrl(value = DEFAULT_COMPANION_URL) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== "http:") return null;
    if (parsed.hostname !== "127.0.0.1") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.pathname !== "/" || parsed.search || parsed.hash) return null;
    if (!parsed.port) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Default Phase 1 transport: never sends HTTP requests or assumes a companion connection.
 */
export function createUnpairedCompanionTransport() {
  return {
    isPaired() {
      return false;
    },
    async sendBatch() {
      return {
        outcome: TransportOutcome.COMPANION_DISCONNECTED,
        acceptedEventIds: [],
        errorCode: "companion_not_paired"
      };
    }
  };
}

/**
 * Authenticated loopback HTTP transport for the Windows Python FastAPI companion (Phase 2).
 */
export function createHttpCompanionTransport({
  getSession,
  onAuthInvalid = null,
  fetchImpl = undefined
} = {}) {
  if (typeof getSession !== "function") {
    throw new Error("getSession function is required.");
  }
  const getFetch = () => (fetchImpl !== undefined ? fetchImpl : globalThis.fetch);

  async function resolveActiveSession() {
    const session = await getSession();
    if (!session || typeof session !== "object" || typeof session.token !== "string" || !session.token) {
      return { ok: false, reason: "missing_token" };
    }
    const baseUrl = validateCompanionBaseUrl(session.companionUrl || DEFAULT_COMPANION_URL);
    if (!baseUrl) {
      return { ok: false, reason: "invalid_companion_url" };
    }
    if (session.expiresAt) {
      const expMs = Date.parse(session.expiresAt);
      if (Number.isNaN(expMs) || Date.now() >= expMs) {
        return { ok: false, reason: "session_expired" };
      }
    }
    return { ok: true, token: session.token, baseUrl };
  }

  return {
    async isPaired() {
      const resolved = await resolveActiveSession();
      return resolved.ok;
    },
    async sendBatch(events) {
      const resolved = await resolveActiveSession();
      if (!resolved.ok) {
        if (resolved.reason === "session_expired" && typeof onAuthInvalid === "function") {
          await onAuthInvalid("session_expired").catch(() => {});
        }
        return {
          outcome: TransportOutcome.AUTH_UNAVAILABLE,
          acceptedEventIds: [],
          errorCode: resolved.reason
        };
      }

      const fetchFn = getFetch();
      if (typeof fetchFn !== "function") {
        return {
          outcome: TransportOutcome.RETRYABLE_FAILURE,
          acceptedEventIds: [],
          errorCode: "fetch_unavailable"
        };
      }

      let response;
      try {
        response = await fetchFn(`${resolved.baseUrl}/api/v1/browser-observations/batch`, {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${resolved.token}`,
            "Content-Type": "application/json",
            "X-TokenTrace-Client": EXTENSION_CLIENT_HEADER
          },
          body: JSON.stringify({ events })
        });
      } catch {
        return {
          outcome: TransportOutcome.RETRYABLE_FAILURE,
          acceptedEventIds: [],
          errorCode: "companion_unreachable"
        };
      }

      if (response.status === 401 || response.status === 403) {
        if (typeof onAuthInvalid === "function") {
          await onAuthInvalid(`http_${response.status}`).catch(() => {});
        }
        return {
          outcome: TransportOutcome.AUTH_UNAVAILABLE,
          acceptedEventIds: [],
          errorCode: `http_${response.status}`
        };
      }

      let body = null;
      try {
        body = await response.json();
      } catch {
        body = null;
      }

      if (response.status === 200 || response.status === 207) {
        const outcome = body?.outcome === TransportOutcome.PARTIALLY_ACCEPTED
          ? TransportOutcome.PARTIALLY_ACCEPTED
          : TransportOutcome.ACCEPTED;
        return {
          outcome,
          acceptedEventIds: Array.isArray(body?.acceptedEventIds) ? body.acceptedEventIds : [],
          errorCode: body?.errorCode || null
        };
      }

      if (response.status === 422 || response.status === 400 || response.status === 413) {
        return {
          outcome: TransportOutcome.PERMANENT_REJECTION,
          acceptedEventIds: Array.isArray(body?.acceptedEventIds) ? body.acceptedEventIds : [],
          errorCode: body?.errorCode || `http_${response.status}`
        };
      }

      return {
        outcome: TransportOutcome.RETRYABLE_FAILURE,
        acceptedEventIds: [],
        errorCode: body?.errorCode || `http_${response.status}`
      };
    }
  };
}

/**
 * Injectable chrome.alarms scheduler wrapper.
 * Registers onAlarm at startup; avoids scheduling repeating or unpaired alarms.
 */
export function createChromeAlarmsScheduler({ alarmsApi = undefined } = {}) {
  const getAlarms = () => (alarmsApi !== undefined ? alarmsApi : globalThis.chrome?.alarms);
  let activeHandler = null;

  function registerListener(onFlushAlarm) {
    const alarms = getAlarms();
    if (!alarms?.onAlarm?.addListener || typeof onFlushAlarm !== "function") return false;
    if (activeHandler) return true;
    activeHandler = alarm => {
      if (alarm?.name === OUTBOX_ALARM_NAME) {
        void Promise.resolve(onFlushAlarm()).catch(() => {});
      }
    };
    alarms.onAlarm.addListener(activeHandler);
    return true;
  }

  async function scheduleOnce(delayMs) {
    const alarms = getAlarms();
    if (!alarms?.create) return false;
    const delayInMinutes = Math.max(MIN_ALARM_DELAY_MINUTES, (Number(delayMs) || 60_000) / 60_000);
    await alarms.create(OUTBOX_ALARM_NAME, { delayInMinutes });
    return true;
  }

  async function clear() {
    const alarms = getAlarms();
    if (!alarms?.clear) return false;
    await alarms.clear(OUTBOX_ALARM_NAME);
    return true;
  }

  return {
    alarmName: OUTBOX_ALARM_NAME,
    registerListener,
    scheduleOnce,
    clear
  };
}

/**
 * Create a serialized batch uploader operating over an outbox, injected transport, and scheduler.
 */
export function createOutboxUploader({
  outbox,
  transport = createUnpairedCompanionTransport(),
  scheduler = null,
  now = () => Date.now()
} = {}) {
  if (!outbox) throw new Error("Outbox instance is required.");

  let flushChain = Promise.resolve();
  let lastKnownPaired = false;
  const deliveryStats = {
    totalAttempts: 0,
    totalAccepted: 0,
    lastAttemptAt: null,
    lastOutcome: null,
    lastErrorCode: null
  };

  async function isTransportConnected() {
    if (!transport || typeof transport.sendBatch !== "function") {
      lastKnownPaired = false;
      return false;
    }
    if (typeof transport.isPaired === "function") {
      lastKnownPaired = Boolean(await Promise.resolve(transport.isPaired()));
      return lastKnownPaired;
    }
    lastKnownPaired = true;
    return true;
  }

  async function runFlush() {
    const nowMs = now();
    await outbox.pruneExpired(nowMs);
    await outbox.recoverExpiredLeases(nowMs);

    if (!(await isTransportConnected())) {
      if (scheduler?.clear) await scheduler.clear().catch(() => {});
      deliveryStats.lastOutcome = TransportOutcome.COMPANION_DISCONNECTED;
      deliveryStats.lastErrorCode = "companion_not_paired";
      return {
        ok: false,
        outcome: TransportOutcome.COMPANION_DISCONNECTED,
        acceptedCount: 0,
        releasedCount: 0
      };
    }

    const claim = await outbox.claimBatch({ nowMs });
    if (!claim.ok) {
      deliveryStats.lastOutcome = TransportOutcome.RETRYABLE_FAILURE;
      deliveryStats.lastErrorCode = claim.error || "claim_failed";
      return {
        ok: false,
        outcome: TransportOutcome.RETRYABLE_FAILURE,
        acceptedCount: 0,
        releasedCount: 0
      };
    }

    if (claim.events.length === 0) {
      if (scheduler?.clear) await scheduler.clear().catch(() => {});
      return {
        ok: true,
        outcome: TransportOutcome.ACCEPTED,
        acceptedCount: 0,
        releasedCount: 0
      };
    }

    const claimedSet = new Set(claim.claimedIds);
    deliveryStats.totalAttempts += 1;
    deliveryStats.lastAttemptAt = new Date(nowMs).toISOString();

    let response;
    try {
      response = await transport.sendBatch(claim.events);
    } catch (error) {
      const errorCode = String(error?.code || error?.message || "transport_threw").slice(0, 64);
      await outbox.releaseOrRetryEvents(claim.claimedIds, { errorCode, nowMs: now() });
      if (scheduler?.scheduleOnce && (await isTransportConnected())) {
        await scheduler.scheduleOnce(outbox.limits.baseRetryDelayMs).catch(() => {});
      }
      deliveryStats.lastOutcome = TransportOutcome.RETRYABLE_FAILURE;
      deliveryStats.lastErrorCode = errorCode;
      return {
        ok: false,
        outcome: TransportOutcome.RETRYABLE_FAILURE,
        acceptedCount: 0,
        releasedCount: claim.claimedIds.length
      };
    }

    const outcome = response?.outcome || TransportOutcome.RETRYABLE_FAILURE;
    const rawAckIds = Array.isArray(response?.acceptedEventIds) ? response.acceptedEventIds : [];
    const validAckIds = [...new Set(rawAckIds.filter(id => typeof id === "string" && claimedSet.has(id)))];
    const ackedSet = new Set(validAckIds);
    const unackedIds = claim.claimedIds.filter(id => !ackedSet.has(id));

    let acceptedCount = 0;
    if (
      validAckIds.length > 0 &&
      (outcome === TransportOutcome.ACCEPTED ||
        outcome === TransportOutcome.PARTIALLY_ACCEPTED ||
        outcome === TransportOutcome.PERMANENT_REJECTION)
    ) {
      const ackResult = await outbox.acknowledgeEvents(validAckIds, { claimId: claim.claimId, nowMs: now() });
      acceptedCount = ackResult.ackedCount || 0;
      deliveryStats.totalAccepted += acceptedCount;
    }

    if (outcome === TransportOutcome.COMPANION_DISCONNECTED || outcome === TransportOutcome.AUTH_UNAVAILABLE) {
      const releaseIds = claim.claimedIds.filter(id => !ackedSet.has(id));
      await outbox.releaseClaims(releaseIds, { errorCode: response?.errorCode || outcome, nowMs: now() });
      if (scheduler?.clear) await scheduler.clear().catch(() => {});
      deliveryStats.lastOutcome = outcome;
      deliveryStats.lastErrorCode = response?.errorCode || outcome;
      return {
        ok: false,
        outcome,
        acceptedCount,
        releasedCount: releaseIds.length
      };
    }

    if (outcome === TransportOutcome.PERMANENT_REJECTION) {
      if (unackedIds.length > 0) {
        await outbox.releaseOrRetryEvents(unackedIds, {
          errorCode: response?.errorCode || "permanent_rejection",
          permanent: true,
          nowMs: now()
        });
      }
      deliveryStats.lastOutcome = outcome;
      deliveryStats.lastErrorCode = response?.errorCode || "permanent_rejection";
      return {
        ok: false,
        outcome,
        acceptedCount,
        releasedCount: unackedIds.length
      };
    }

    if (unackedIds.length > 0) {
      await outbox.releaseOrRetryEvents(unackedIds, {
        errorCode: response?.errorCode || (outcome === TransportOutcome.PARTIALLY_ACCEPTED ? "partial_unacknowledged" : "retryable_failure"),
        nowMs: now()
      });
      if (scheduler?.scheduleOnce && (await isTransportConnected())) {
        await scheduler.scheduleOnce(outbox.limits.baseRetryDelayMs).catch(() => {});
      }
    } else if (scheduler?.clear) {
      await scheduler.clear().catch(() => {});
    }

    deliveryStats.lastOutcome = outcome;
    deliveryStats.lastErrorCode = unackedIds.length > 0 ? (response?.errorCode || outcome) : null;
    return {
      ok: unackedIds.length === 0,
      outcome: unackedIds.length === 0 ? TransportOutcome.ACCEPTED : outcome,
      acceptedCount,
      releasedCount: unackedIds.length
    };
  }

  function flushOnce() {
    const task = flushChain.then(runFlush, runFlush);
    flushChain = task.catch(() => {});
    return task;
  }

  function getDeliveryStats() {
    return { ...deliveryStats, paired: lastKnownPaired };
  }

  return {
    flushOnce,
    getDeliveryStats,
    isTransportConnected
  };
}
