/**
 * Safe bridge between the React panel UI and the MV3 background service worker.
 * Never persists API keys, pairing secrets, or bearer tokens.
 */

export const HOST_ORIGINS = ["http://*/*", "https://*/*"];
export const COMPANION_ORIGIN = "http://127.0.0.1/*";
const DEFAULT_MESSAGE_TIMEOUT_MS = 15000;

function getChromeApi() {
  return typeof globalThis !== "undefined" ? globalThis.chrome : undefined;
}

export function hasExtensionRuntime() {
  const chromeApi = getChromeApi();
  return typeof chromeApi?.runtime?.sendMessage === "function";
}

export function isDevPreviewEnvironment() {
  const isDev = typeof import.meta !== "undefined" && Boolean(import.meta.env && import.meta.env.DEV);
  return Boolean(isDev && !hasExtensionRuntime());
}

export function getRuntimeContextStatus() {
  const hasRuntime = hasExtensionRuntime();
  const isDev = typeof import.meta !== "undefined" && Boolean(import.meta.env && import.meta.env.DEV);
  return {
    hasExtensionRuntime: hasRuntime,
    isDevPreview: Boolean(isDev && !hasRuntime),
    isProductionMissingRuntime: Boolean(!isDev && !hasRuntime)
  };
}

export async function sendRuntimeMessage(payload, { timeoutMs = DEFAULT_MESSAGE_TIMEOUT_MS } = {}) {
  const chromeApi = getChromeApi();
  if (typeof chromeApi?.runtime?.sendMessage !== "function") {
    return {
      ok: false,
      unavailable: true,
      error: "Chrome extension runtime is unavailable in this environment."
    };
  }

  let timerId = null;
  try {
    const sendPromise = Promise.resolve(chromeApi.runtime.sendMessage(payload));
    const timeoutPromise = new Promise(resolve => {
      timerId = setTimeout(() => {
        resolve({
          ok: false,
          timedOut: true,
          error: "Background service worker request timed out. Please try again."
        });
      }, timeoutMs);
    });
    const response = await Promise.race([sendPromise, timeoutPromise]);
    if (!response || typeof response !== "object") {
      return {
        ok: false,
        unavailable: true,
        error: "Background service worker returned no response."
      };
    }
    return response;
  } catch (err) {
    return {
      ok: false,
      unavailable: true,
      error: String(err?.message || err || "Could not reach TokenTrace background service.")
    };
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

export async function queryActiveTab() {
  const chromeApi = getChromeApi();
  if (!chromeApi?.tabs?.query) return null;
  try {
    const tabs = await chromeApi.tabs.query({ active: true, currentWindow: true });
    return Array.isArray(tabs) && tabs[0] ? tabs[0] : null;
  } catch {
    return null;
  }
}

export async function checkHostPermissions(origins = HOST_ORIGINS) {
  const chromeApi = getChromeApi();
  if (!chromeApi?.permissions?.contains) return false;
  try {
    return Boolean(await chromeApi.permissions.contains({ origins }));
  } catch {
    return false;
  }
}

export async function requestHostPermissions(origins = HOST_ORIGINS) {
  const chromeApi = getChromeApi();
  if (!chromeApi?.permissions?.request) return false;
  try {
    return Boolean(await chromeApi.permissions.request({ origins }));
  } catch {
    return false;
  }
}

export async function readTrustedOrigins() {
  const chromeApi = getChromeApi();
  if (!chromeApi?.storage?.local?.get) return {};
  try {
    const data = await chromeApi.storage.local.get("tt_trusted_origins");
    const raw = data?.tt_trusted_origins;
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  } catch {
    return {};
  }
}

const chromeBindings = new WeakMap();

function detachBinding(binding) {
  for (const cleanup of binding.cleanups) {
    try {
      cleanup();
    } catch {
      // Ignore teardown errors when runtime disconnects
    }
  }
  binding.cleanups = [];
}

function getOrBindChromeListeners(chromeApi) {
  let binding = chromeBindings.get(chromeApi);
  if (!binding) {
    binding = { subscribers: new Set(), cleanups: [] };
    chromeBindings.set(chromeApi, binding);
  }
  if (binding.cleanups.length > 0) return binding;

  const notify = (key, ...args) => {
    for (const sub of binding.subscribers) {
      try {
        sub[key]?.(...args);
      } catch {
        // Keep other listeners healthy if one callback throws
      }
    }
  };

  if (chromeApi?.storage?.onChanged?.addListener) {
    const fn = () => notify("onStorageChanged");
    chromeApi.storage.onChanged.addListener(fn);
    binding.cleanups.push(() => chromeApi.storage.onChanged.removeListener?.(fn));
  }

  if (chromeApi?.tabs?.onActivated?.addListener) {
    const fn = () => notify("onTabActivated");
    chromeApi.tabs.onActivated.addListener(fn);
    binding.cleanups.push(() => chromeApi.tabs.onActivated.removeListener?.(fn));
  }

  if (chromeApi?.tabs?.onUpdated?.addListener) {
    const fn = (tabId, changeInfo) => notify("onTabUpdated", tabId, changeInfo);
    chromeApi.tabs.onUpdated.addListener(fn);
    binding.cleanups.push(() => chromeApi.tabs.onUpdated.removeListener?.(fn));
  }

  if (chromeApi?.windows?.onFocusChanged?.addListener) {
    const fn = windowId => {
      if (windowId !== -1) notify("onWindowFocused", windowId);
    };
    chromeApi.windows.onFocusChanged.addListener(fn);
    binding.cleanups.push(() => chromeApi.windows.onFocusChanged.removeListener?.(fn));
  }

  return binding;
}

export function subscribeExtensionEvents({
  onStorageChanged,
  onTabActivated,
  onTabUpdated,
  onWindowFocused
}) {
  const chromeApi = getChromeApi();
  if (!chromeApi) {
    return () => {};
  }

  const subscriber = { onStorageChanged, onTabActivated, onTabUpdated, onWindowFocused };
  const binding = getOrBindChromeListeners(chromeApi);
  binding.subscribers.add(subscriber);

  return () => {
    binding.subscribers.delete(subscriber);
    if (binding.subscribers.size === 0) {
      detachBinding(binding);
    }
  };
}

export function getExtensionStatus(tabId) {
  return sendRuntimeMessage({ type: "TT_GET_STATE", tabId });
}

export function getDeveloperState() {
  return sendRuntimeMessage({ type: "TT_GET_DEVELOPER_STATE" });
}

export function startMonitoring(tabId, origin) {
  return sendRuntimeMessage({ type: "TT_START_MONITORING", tabId, origin });
}

export function stopMonitoring(tabId) {
  return sendRuntimeMessage({ type: "TT_STOP_MONITORING", tabId });
}

export function rescanTab(tabId) {
  return sendRuntimeMessage({ type: "TT_RESCAN", tabId });
}

export function clearAlerts() {
  return sendRuntimeMessage({ type: "TT_CLEAR_ALERTS" });
}

export function trustDestination(sourceOrigin, destinationOrigin) {
  return sendRuntimeMessage({ type: "TT_TRUST_DESTINATION", sourceOrigin, destinationOrigin });
}

export function revokeTrustDestination(sourceOrigin, destinationOrigin) {
  return sendRuntimeMessage({ type: "TT_REVOKE_TRUST_DESTINATION", sourceOrigin, destinationOrigin });
}

export function setDeveloperMode(enabled, clearQueued = false) {
  return sendRuntimeMessage({
    type: "TT_SET_DEVELOPER_MODE",
    enabled: Boolean(enabled),
    clearQueued: Boolean(clearQueued)
  });
}

export function clearOutbox() {
  return sendRuntimeMessage({ type: "TT_CLEAR_OUTBOX" });
}

export function getCompanionStatus() {
  return sendRuntimeMessage({ type: "TT_GET_DEVELOPER_STATE" });
}

export function startPairing({ pairingCode, url } = {}) {
  return sendRuntimeMessage({ type: "TT_PAIR_COMPANION", pairingCode, url });
}

export function disconnectCompanion() {
  return sendRuntimeMessage({ type: "TT_DISCONNECT_COMPANION" });
}

export function flushOutbox() {
  return sendRuntimeMessage({ type: "TT_FLUSH_OUTBOX" });
}

export function getTimeline(params = {}) {
  return sendRuntimeMessage({ type: "TT_GET_TIMELINE", ...params });
}

export function getNetworkSensorStatus() {
  return sendRuntimeMessage({ type: "TT_GET_NETWORK_SENSOR_STATUS" });
}

export function startNetworkSensor() {
  return sendRuntimeMessage({ type: "TT_START_NETWORK_SENSOR" });
}

export function stopNetworkSensor() {
  return sendRuntimeMessage({ type: "TT_STOP_NETWORK_SENSOR" });
}

export function getLabStatus() {
  return sendRuntimeMessage({ type: "TT_GET_LAB_STATUS" });
}

export function startLabSession(options = {}) {
  return sendRuntimeMessage({ type: "TT_START_LAB_SESSION", ...options });
}

export function runDockerReplay() {
  return sendRuntimeMessage({ type: "TT_RUN_DOCKER_REPLAY" }, { timeoutMs: 30000 });
}

export function runCorrelation() {
  return sendRuntimeMessage({ type: "TT_RUN_CORRELATION" });
}

export function cleanupLab() {
  return sendRuntimeMessage({ type: "TT_CLEANUP_LAB" });
}

export function getAIStatus() {
  return sendRuntimeMessage({ type: "TT_GET_AI_STATUS" });
}

export function listAIAnalyses(browserEventId = null, limit = 10) {
  const payload = { type: "TT_GET_AI_ANALYSES", limit };
  if (typeof browserEventId === "string" && browserEventId.trim()) {
    payload.browserEventId = browserEventId.trim();
  }
  return sendRuntimeMessage(payload);
}

export function previewAIAnalysis(browserEventId) {
  return sendRuntimeMessage({ type: "TT_PREVIEW_AI_ANALYSIS", browserEventId });
}

export function runAIAnalysis({ browserEventId, previewDigest, consentGranted }) {
  return sendRuntimeMessage(
    {
      type: "TT_RUN_AI_ANALYSIS",
      browserEventId,
      previewDigest,
      consentGranted: Boolean(consentGranted)
    },
    { timeoutMs: 30000 }
  );
}

