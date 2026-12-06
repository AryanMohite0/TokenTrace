import {
  MAX_VALUE_LENGTH,
  buildExposureAlert,
  extractRequestCandidates,
  fingerprintVariants,
  importHmacKey,
  isUnapprovedDestination,
  normalizeExactOrigin
} from "../lib/core.js";

const KEY_NAME = "tt_hmac_key_b64";
const VAULT_NAME = "tt_fingerprint_vault";
const ALERTS_NAME = "tt_alerts";
const MONITORED_NAME = "tt_monitored_tabs";
const TRUST_NAME = "tt_trusted_origins";
const HOST_ORIGINS = ["http://*/*", "https://*/*"];
const WEB_REQUEST_FILTER = { urls: HOST_ORIGINS };
const WEB_REQUEST_EXTRA_INFO = ["requestBody"];
const MAX_ALERTS = 100;
const MAX_FINGERPRINTS_PER_TAB = 1500;
const MAX_TRUSTED_PER_ORIGIN = 100;

function parseTabId(value) {
  return Number.isInteger(value) && value >= 0 ? value : -1;
}

// In-worker promise queues serialize read-modify-write mutations without holding session state in globals.
const mutationQueues = new Map();
function enqueue(bucket, task) {
  const prev = mutationQueues.get(bucket) || Promise.resolve();
  const next = prev.then(task, task);
  const settled = next.catch(() => {});
  mutationQueues.set(bucket, settled);
  return next;
}

function parseHttpOrigin(url) {
  if (typeof url !== "string" || !url) return null;
  try {
    const parsed = new URL(url);
    return ["http:", "https:"].includes(parsed.protocol) ? parsed.origin : null;
  } catch {
    return null;
  }
}

function isPanelSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id || sender.tab) return false;
  if (typeof sender.url !== "string") return false;
  return sender.url.startsWith(chrome.runtime.getURL(""));
}

function isTopFrameTabSender(sender) {
  return Boolean(
    sender &&
    sender.id === chrome.runtime.id &&
    sender.tab &&
    Number.isInteger(sender.tab.id) &&
    sender.tab.id >= 0 &&
    sender.frameId === 0
  );
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function getOrCreateSessionKey() {
  return enqueue("sessionKey", async () => {
    const stored = await chrome.storage.session.get(KEY_NAME);
    if (typeof stored[KEY_NAME] === "string") {
      try {
        if (base64ToBytes(stored[KEY_NAME]).length === 32) return stored[KEY_NAME];
      } catch {}
    }
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const key = bytesToBase64(bytes);
    await chrome.storage.session.set({ [KEY_NAME]: key });
    return key;
  });
}

async function getMonitoredTabs() {
  const data = await chrome.storage.session.get(MONITORED_NAME);
  return data[MONITORED_NAME] || {};
}
async function setMonitoredTabs(tabs) {
  await chrome.storage.session.set({ [MONITORED_NAME]: tabs });
}
async function clearTabVault(tabId) {
  const data = await chrome.storage.session.get(VAULT_NAME);
  const vault = data[VAULT_NAME] || {};
  delete vault[String(tabId)];
  await chrome.storage.session.set({ [VAULT_NAME]: vault });
}
async function stopTabSession(tabId, notifyScanner = false) {
  const tabs = await getMonitoredTabs();
  const hadEntry = Object.prototype.hasOwnProperty.call(tabs, String(tabId));
  if (hadEntry) {
    delete tabs[String(tabId)];
    await setMonitoredTabs(tabs);
  }
  await clearTabVault(tabId);
  if (notifyScanner) {
    await chrome.tabs.sendMessage(tabId, { type: "TOKEN_TRACE_STOP" }).catch(() => {});
  }
  return hadEntry;
}

async function registerFingerprintSnapshot(tabId, sourceOrigin, senderUrl, candidates) {
  const canonicalOrigin = parseHttpOrigin(sourceOrigin);
  if (!canonicalOrigin || canonicalOrigin !== sourceOrigin || parseHttpOrigin(senderUrl) !== canonicalOrigin || !Array.isArray(candidates)) {
    return { ok: false, accepted: 0 };
  }
  return enqueue("sessionState", async () => {
    const monitored = await getMonitoredTabs();
    if (monitored[String(tabId)] !== canonicalOrigin) return { ok: false, accepted: 0 };

    const data = await chrome.storage.session.get(VAULT_NAME);
    const vault = data[VAULT_NAME] || {};
    // Replace the tab snapshot so credentials removed during logout/rotation do not remain matchable.
    const records = {};
    let accepted = 0;
    const safeLabels = new Set(["refresh_token", "access_token", "jwt", "session_credential", "auth_token", "bearer_token", "high_entropy_value", "credential_value"]);
    const safeSourceTypes = new Set(["localStorage", "sessionStorage", "cookie"]);
    const safeCandidateKinds = new Set(["auth_named", "jwt_shaped", "high_entropy_candidate"]);

    for (const candidate of candidates.slice(0, 100)) {
      if (!candidate || typeof candidate !== "object") continue;
      if (!safeSourceTypes.has(candidate.sourceType) || !safeCandidateKinds.has(candidate.candidateKind)) continue;
      if (!Array.isArray(candidate.fingerprints)) continue;
      const requestedLabel = String(candidate.sourceLabel || "credential_value").toLowerCase();
      const label = safeLabels.has(requestedLabel) ? requestedLabel : "credential_value";

      for (const hash of candidate.fingerprints.slice(0, 8)) {
        if (typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash)) continue;
        records[hash] = {
          sourceOrigin: canonicalOrigin,
          sourceType: candidate.sourceType,
          sourceLabel: label,
          candidateKind: candidate.candidateKind,
          seenAt: new Date().toISOString()
        };
        accepted++;
      }
    }

    // Do not wipe a valid snapshot if a non-empty registration contained only malformed entries.
    if (candidates.length > 0 && accepted === 0) return { ok: false, accepted: 0 };

    const entries = Object.entries(records);
    if (entries.length > MAX_FINGERPRINTS_PER_TAB) {
      for (const [hash] of entries.slice(0, entries.length - MAX_FINGERPRINTS_PER_TAB)) delete records[hash];
    }
    vault[String(tabId)] = records;
    await chrome.storage.session.set({ [VAULT_NAME]: vault });
    return { ok: true, accepted };
  });
}

async function getTrustedOrigins(sourceOrigin) {
  const data = await chrome.storage.local.get(TRUST_NAME);
  const map = data[TRUST_NAME] || {};
  return Array.isArray(map[sourceOrigin]) ? map[sourceOrigin] : [];
}

async function saveAlert(alert) {
  return enqueue("alerts", async () => {
    const data = await chrome.storage.local.get(ALERTS_NAME);
    const alerts = Array.isArray(data[ALERTS_NAME]) ? data[ALERTS_NAME] : [];
    // Avoid duplicate alerts for the same request ID during repeated event delivery.
    if (alert.requestId && alerts.some(item => item.requestId === alert.requestId && item.destinationOrigin === alert.destinationOrigin)) return;
    alerts.unshift(alert);
    await chrome.storage.local.set({ [ALERTS_NAME]: alerts.slice(0, MAX_ALERTS) });
  });
}

async function inspectRequest(details) {
  if (!details || !Number.isInteger(details.tabId) || details.tabId < 0) return;
  // MVP inspects only requests initiated by the monitored top-level frame.
  if (details.frameId !== 0) return;
  if (typeof details.initiator === "string" && details.initiator.startsWith("chrome-extension://")) return;

  const monitored = await getMonitoredTabs();
  const expectedOrigin = monitored[String(details.tabId)];
  if (!expectedOrigin) return;

  // Validate exact initiator/document attribution; skip ambiguous or cross-origin sub-requests.
  if (typeof details.initiator === "string") {
    if (normalizeExactOrigin(details.initiator) !== expectedOrigin) return;
  } else if (typeof details.documentUrl === "string") {
    if (parseHttpOrigin(details.documentUrl) !== expectedOrigin) return;
  } else {
    return;
  }

  const destinationOrigin = parseHttpOrigin(details.url);
  if (!destinationOrigin) return;

  const vaultData = await chrome.storage.session.get(VAULT_NAME);
  const records = (vaultData[VAULT_NAME] || {})[String(details.tabId)] || {};
  if (!Object.keys(records).length) return;

  const discovered = extractRequestCandidates(details);
  if (!discovered.length) return;

  const keyData = await chrome.storage.session.get(KEY_NAME);
  if (!keyData[KEY_NAME]) return;
  const cryptoKey = await importHmacKey(base64ToBytes(keyData[KEY_NAME]));

  for (const item of discovered) {
    if (typeof item.value !== "string" || item.value.length < 12 || item.value.length > MAX_VALUE_LENGTH) continue;
    const hashes = await fingerprintVariants(cryptoKey, item.value);
    for (const hash of hashes) {
      const source = records[hash];
      if (!source) continue;
      // Only evaluate the credential against its recorded source origin.
      if (source.sourceOrigin !== expectedOrigin) continue;
      const latestMonitored = await getMonitoredTabs();
      if (latestMonitored[String(details.tabId)] !== expectedOrigin) return;

      const approvedOrigins = await getTrustedOrigins(source.sourceOrigin);
      if (!isUnapprovedDestination(source.sourceOrigin, destinationOrigin, approvedOrigins)) continue;

      const alert = buildExposureAlert({
        source,
        destinationOrigin,
        method: details.method,
        requestId: details.requestId
      });
      await saveAlert(alert);
      return; // One finding per request is sufficient for the MVP.
    }
  }
}

async function injectScanner(tabId, expectedOrigin) {
  try {
    const monitored = await getMonitoredTabs();
    if (monitored[String(tabId)] !== expectedOrigin) return;
    const tab = await chrome.tabs.get(tabId);
    if (parseHttpOrigin(tab?.url) !== expectedOrigin) return;
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ["content/scanner.js"],
      world: "ISOLATED"
    });
  } catch (error) {
    // Restricted browser pages and permission races are expected limitations.
    console.warn("TokenTrace could not inject scanner into this tab:", String(error).slice(0, 160));
  }
}

async function stopAllMonitoringSessions() {
  return enqueue("sessionState", async () => {
    const [monitored, vaultData] = await Promise.all([
      getMonitoredTabs(),
      chrome.storage.session.get(VAULT_NAME)
    ]);
    const tabIds = Object.keys(monitored);
    const vault = vaultData[VAULT_NAME] || {};
    if (tabIds.length === 0 && Object.keys(vault).length === 0) return 0;

    for (const tabIdStr of tabIds) {
      const tabId = Number(tabIdStr);
      if (Number.isInteger(tabId) && tabId >= 0) {
        await chrome.tabs.sendMessage(tabId, { type: "TOKEN_TRACE_STOP" }).catch(() => {});
      }
    }
    await chrome.storage.session.set({
      [MONITORED_NAME]: {},
      [VAULT_NAME]: {}
    });
    return tabIds.length;
  });
}

function handleBeforeRequest(details) {
  void inspectRequest(details).catch(error => console.warn("TokenTrace inspection error:", String(error).slice(0, 160)));
}

function isMissingHostPermissionError(error) {
  const message = String(error?.message || error || "");
  return /host permissions?/i.test(message);
}

async function hasRequiredHostPermissions() {
  try {
    return Boolean(await chrome.permissions.contains({ origins: HOST_ORIGINS }));
  } catch {
    return false;
  }
}

function registerWebRequestObserver() {
  try {
    if (chrome.webRequest.onBeforeRequest.hasListener(handleBeforeRequest)) {
      return { ok: true, registered: true, alreadyRegistered: true };
    }
    chrome.webRequest.onBeforeRequest.addListener(
      handleBeforeRequest,
      WEB_REQUEST_FILTER,
      WEB_REQUEST_EXTRA_INFO
    );
    return { ok: true, registered: chrome.webRequest.onBeforeRequest.hasListener(handleBeforeRequest), alreadyRegistered: false };
  } catch (error) {
    if (isMissingHostPermissionError(error)) {
      return { ok: false, registered: false, missingPermissions: true };
    }
    console.warn("TokenTrace could not register webRequest observer:", String(error?.message || error).slice(0, 160));
    return { ok: false, registered: false, missingPermissions: false };
  }
}

function unregisterWebRequestObserver() {
  try {
    if (chrome.webRequest.onBeforeRequest.hasListener(handleBeforeRequest)) {
      chrome.webRequest.onBeforeRequest.removeListener(handleBeforeRequest);
    }
  } catch (error) {
    console.warn("TokenTrace could not remove webRequest observer:", String(error?.message || error).slice(0, 160));
  }
}

async function reconcileWebRequestObserver() {
  if (await hasRequiredHostPermissions()) {
    return registerWebRequestObserver();
  }
  unregisterWebRequestObserver();
  await stopAllMonitoringSessions();
  return { ok: false, registered: false, missingPermissions: true };
}

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.storage.session.clear();
  await getOrCreateSessionKey();
  const existing = await chrome.storage.local.get([ALERTS_NAME, TRUST_NAME]);
  await chrome.storage.local.remove(MONITORED_NAME);
  await chrome.storage.local.set({
    [ALERTS_NAME]: Array.isArray(existing[ALERTS_NAME]) ? existing[ALERTS_NAME].slice(0, MAX_ALERTS) : [],
    [TRUST_NAME]: existing[TRUST_NAME] && typeof existing[TRUST_NAME] === "object" && !Array.isArray(existing[TRUST_NAME])
      ? existing[TRUST_NAME] : {}
  });
  await reconcileWebRequestObserver();
});
chrome.runtime.onStartup.addListener(async () => {
  // Tab IDs and storage.session contents do not survive a browser restart as a valid monitoring session.
  await chrome.storage.local.remove(MONITORED_NAME);
  await chrome.storage.session.clear();
  await getOrCreateSessionKey();
  await reconcileWebRequestObserver();
});

chrome.action.onClicked.addListener(async tab => {
  if (Number.isInteger(tab?.id)) {
    try { await chrome.sidePanel.open({ tabId: tab.id }); } catch (error) {
      console.warn("Could not open TokenTrace panel:", String(error).slice(0, 120));
    }
  }
});

// Attempt synchronous top-level registration so MV3 wake-ups work immediately when permissions are persisted;
// missing optional host permissions fail safely without interrupting downstream listener registration.
registerWebRequestObserver();
void enqueue("permissions", reconcileWebRequestObserver);

chrome.permissions.onAdded.addListener(() => {
  void enqueue("permissions", async () => {
    if (await hasRequiredHostPermissions()) {
      registerWebRequestObserver();
    }
  });
});

chrome.permissions.onRemoved.addListener(() => {
  void enqueue("permissions", async () => {
    if (await hasRequiredHostPermissions()) return;
    unregisterWebRequestObserver();
    await stopAllMonitoringSessions();
  });
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (!changeInfo.url && changeInfo.status !== "complete" && changeInfo.status !== "loading") return;
  void enqueue("sessionState", async () => {
    const monitored = await getMonitoredTabs();
    const expectedOrigin = monitored[String(tabId)];
    if (!expectedOrigin) return;

    const currentUrl = changeInfo.url || tab?.url;
    const currentOrigin = parseHttpOrigin(currentUrl);

    if (currentOrigin !== expectedOrigin) {
      await stopTabSession(tabId, true);
      return;
    }
    if (changeInfo.status === "loading") {
      await clearTabVault(tabId);
      return;
    }
    if (changeInfo.status === "complete") {
      await injectScanner(tabId, expectedOrigin);
    }
  });
});

chrome.tabs.onRemoved.addListener(tabId => {
  void enqueue("sessionState", async () => {
    await stopTabSession(tabId, false);
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object" || Array.isArray(message) || typeof message.type !== "string") return;

  if (message.type === "TT_GET_HMAC_KEY") {
    if (!isTopFrameTabSender(sender)) return;
    getMonitoredTabs().then(async monitored => {
      const origin = monitored[String(sender.tab.id)];
      if (!origin || parseHttpOrigin(sender.url) !== origin) return sendResponse({ ok: false });
      sendResponse({ ok: true, key: await getOrCreateSessionKey() });
    }).catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "TT_REGISTER_FINGERPRINTS") {
    if (!isTopFrameTabSender(sender)) return;
    const sourceOrigin = typeof message.sourceOrigin === "string" ? message.sourceOrigin : "";
    registerFingerprintSnapshot(sender.tab.id, sourceOrigin, sender.url || "", message.candidates)
      .then(result => sendResponse(result))
      .catch(() => sendResponse({ ok: false, accepted: 0 }));
    return true;
  }

  if (!isPanelSender(sender)) return;

  if (message.type === "TT_START_MONITORING") {
    enqueue("sessionState", async () => {
      const tabId = parseTabId(message.tabId);
      const origin = typeof message.origin === "string" ? message.origin : "";
      if (tabId < 0) throw new Error("Invalid tab");
      if (parseHttpOrigin(origin) !== origin) throw new Error("Unsupported origin");

      const hasPermission = await hasRequiredHostPermissions();
      if (!hasPermission) throw new Error("Website access permission is required before monitoring can start.");
      const observerStatus = registerWebRequestObserver();
      if (!observerStatus.registered) {
        throw new Error("Could not register network request observer for this tab.");
      }

      let tab;
      try {
        tab = await chrome.tabs.get(tabId);
      } catch {
        throw new Error("The selected tab is no longer available.");
      }
      const liveOrigin = parseHttpOrigin(tab?.url);
      if (!liveOrigin) throw new Error("Only normal HTTP and HTTPS pages can be monitored.");
      if (liveOrigin !== origin) throw new Error("The active tab navigated to a different origin before monitoring started.");

      const tabs = await getMonitoredTabs();
      tabs[String(tabId)] = origin;
      await setMonitoredTabs(tabs);
      await clearTabVault(tabId);
      await getOrCreateSessionKey();
      await injectScanner(tabId, origin);
      return { ok: true, origin };
    })
      .then(res => sendResponse(res))
      .catch(error => sendResponse({ ok: false, error: String(error.message || error) }));
    return true;
  }

  if (message.type === "TT_STOP_MONITORING") {
    enqueue("sessionState", async () => {
      const tabId = parseTabId(message.tabId);
      if (tabId < 0) return { ok: false };
      await stopTabSession(tabId, true);
      return { ok: true };
    })
      .then(res => sendResponse(res))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "TT_GET_STATE") {
    (async () => {
      const [alertsData, monitored, vaultData] = await Promise.all([
        chrome.storage.local.get(ALERTS_NAME), getMonitoredTabs(), chrome.storage.session.get(VAULT_NAME)
      ]);
      const tabId = parseTabId(message.tabId);
      const records = tabId >= 0
        ? (vaultData[VAULT_NAME] || {})[String(tabId)] || {}
        : {};
      const alerts = Array.isArray(alertsData[ALERTS_NAME]) ? alertsData[ALERTS_NAME].slice(0, MAX_ALERTS) : [];
      sendResponse({
        ok: true,
        monitored: tabId >= 0 ? Boolean(monitored[String(tabId)]) : false,
        origin: tabId >= 0 ? (monitored[String(tabId)] || null) : null,
        candidateCount: new Set(Object.values(records).map(record => `${record.sourceType}:${record.sourceLabel}`)).size,
        alerts
      });
    })().catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "TT_RESCAN") {
    const tabId = parseTabId(message.tabId);
    if (tabId < 0) {
      sendResponse({ ok: false });
      return;
    }
    getMonitoredTabs().then(async monitored => {
      const origin = monitored[String(tabId)];
      if (origin) await injectScanner(tabId, origin);
      sendResponse({ ok: Boolean(origin) });
    }).catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "TT_CLEAR_ALERTS") {
    enqueue("alerts", () => chrome.storage.local.set({ [ALERTS_NAME]: [] }))
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "TT_TRUST_DESTINATION") {
    enqueue("trust", async () => {
      const sourceOrigin = normalizeExactOrigin(message.sourceOrigin);
      const destinationOrigin = normalizeExactOrigin(message.destinationOrigin);
      if (!sourceOrigin || !destinationOrigin) throw new Error("Only exact HTTP/HTTPS origins can be trusted.");
      const data = await chrome.storage.local.get(TRUST_NAME);
      const trusted = data[TRUST_NAME] && typeof data[TRUST_NAME] === "object" && !Array.isArray(data[TRUST_NAME])
        ? data[TRUST_NAME] : {};
      const existingList = Array.isArray(trusted[sourceOrigin]) ? trusted[sourceOrigin] : [];
      trusted[sourceOrigin] = [...new Set([...existingList, destinationOrigin])].slice(0, MAX_TRUSTED_PER_ORIGIN);
      await chrome.storage.local.set({ [TRUST_NAME]: trusted });
    })
      .then(() => sendResponse({ ok: true }))
      .catch(error => sendResponse({ ok: false, error: String(error.message || error) }));
    return true;
  }
});
