import test from "node:test";
import assert from "node:assert/strict";

function createWebRequestPermissionHarness({ initialGrantedOrigins = [], initialAlerts = [], initialTrusted = {} } = {}) {
  const grantedOrigins = new Set(initialGrantedOrigins);
  const sessionMap = new Map();
  const localMap = new Map();
  if (initialAlerts.length) localMap.set("tt_alerts", structuredClone(initialAlerts));
  if (Object.keys(initialTrusted).length) localMap.set("tt_trusted_origins", structuredClone(initialTrusted));

  const tabsMap = new Map([
    [1, { id: 1, url: "http://127.0.0.1:4173/index.html" }],
    [2, { id: 2, url: "https://app.example/home" }]
  ]);

  let listeners;
  const executedScripts = [];
  const tabMessages = [];
  const extId = "tt-hotfix-ext-id";

  function resetWorkerListeners() {
    listeners = {
      onInstalled: [],
      onStartup: [],
      actionClicked: [],
      onBeforeRequest: [],
      tabsUpdated: [],
      tabsRemoved: [],
      runtimeMessages: [],
      permissionsAdded: [],
      permissionsRemoved: []
    };
  }
  resetWorkerListeners();

  const chrome = {
    storage: {
      session: {
        get: async keys => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (sessionMap.has(k)) out[k] = structuredClone(sessionMap.get(k));
          return out;
        },
        set: async items => { for (const [k, v] of Object.entries(items)) sessionMap.set(k, structuredClone(v)); },
        remove: async keys => { for (const k of (Array.isArray(keys) ? keys : [keys])) sessionMap.delete(k); },
        clear: async () => sessionMap.clear()
      },
      local: {
        get: async keys => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (localMap.has(k)) out[k] = structuredClone(localMap.get(k));
          return out;
        },
        set: async items => { for (const [k, v] of Object.entries(items)) localMap.set(k, structuredClone(v)); },
        remove: async keys => { for (const k of (Array.isArray(keys) ? keys : [keys])) localMap.delete(k); }
      }
    },
    permissions: {
      contains: async ({ origins = [] }) => origins.every(o => grantedOrigins.has(o)),
      onAdded: { addListener: fn => listeners.permissionsAdded.push(fn) },
      onRemoved: { addListener: fn => listeners.permissionsRemoved.push(fn) }
    },
    tabs: {
      get: async id => {
        const tab = tabsMap.get(id);
        if (!tab) throw new Error(`No tab ${id}`);
        return { ...tab };
      },
      sendMessage: async (tabId, msg) => {
        tabMessages.push({ tabId, msg });
        return { ok: true };
      },
      onUpdated: { addListener: fn => listeners.tabsUpdated.push(fn) },
      onRemoved: { addListener: fn => listeners.tabsRemoved.push(fn) }
    },
    scripting: {
      executeScript: async spec => {
        executedScripts.push(spec);
        return [{ result: null }];
      }
    },
    sidePanel: { open: async () => {} },
    action: { onClicked: { addListener: fn => listeners.actionClicked.push(fn) } },
    webRequest: {
      onBeforeRequest: {
        hasListener: fn => listeners.onBeforeRequest.includes(fn),
        addListener: fn => {
          if (!grantedOrigins.has("http://*/*") || !grantedOrigins.has("https://*/*")) {
            throw new Error("You need to request host permissions in the manifest file in order to be notified about requests from the webRequest API.");
          }
          if (!listeners.onBeforeRequest.includes(fn)) listeners.onBeforeRequest.push(fn);
        },
        removeListener: fn => {
          const idx = listeners.onBeforeRequest.indexOf(fn);
          if (idx !== -1) listeners.onBeforeRequest.splice(idx, 1);
        }
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: fn => listeners.onInstalled.push(fn) },
      onStartup: { addListener: fn => listeners.onStartup.push(fn) },
      onMessage: { addListener: fn => listeners.runtimeMessages.push(fn) },
      sendMessage: async (message, senderOverride = null) => {
        const sender = senderOverride || { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
        for (const fn of listeners.runtimeMessages) {
          let done = false;
          const res = await new Promise(resolve => {
            const ret = fn(message, sender, r => { done = true; resolve(r); });
            if (ret !== true && !done) resolve(undefined);
          });
          if (res !== undefined) return res;
        }
        return undefined;
      }
    }
  };

  let seq = 0;
  async function bootWorker() {
    resetWorkerListeners();
    globalThis.chrome = chrome;
    seq++;
    await import(`../background/service-worker.js?hotfix=${Date.now()}_${seq}`);
    await new Promise(r => setTimeout(r, 15));
  }

  async function grantOrigins(origins) {
    for (const o of origins) grantedOrigins.add(o);
    for (const fn of listeners.permissionsAdded) await fn({ origins });
    await new Promise(r => setTimeout(r, 15));
  }

  async function revokeOrigins(origins) {
    for (const o of origins) grantedOrigins.delete(o);
    for (const fn of listeners.permissionsRemoved) await fn({ origins });
    await new Promise(r => setTimeout(r, 15));
  }

  return {
    chrome,
    grantedOrigins,
    sessionMap,
    localMap,
    executedScripts,
    tabMessages,
    getListeners: () => listeners,
    bootWorker,
    grantOrigins,
    revokeOrigins
  };
}

test("Hotfix Test A: initial startup without host permissions does not throw and keeps worker functional", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: [] });
  await h.bootWorker();

  assert.equal(h.getListeners().onBeforeRequest.length, 0);
  assert.equal(h.getListeners().runtimeMessages.length, 1);
  assert.equal(h.getListeners().permissionsAdded.length, 1);
  assert.equal(h.getListeners().permissionsRemoved.length, 1);

  const state = await h.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.ok, true);
  assert.equal(state.monitored, false);
});

test("Hotfix Test B: permission grant registers webRequest observer only once both HTTP and HTTPS are granted", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: [] });
  await h.bootWorker();

  await h.grantOrigins(["http://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 0);

  await h.grantOrigins(["https://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 1);
});

test("Hotfix Test C: duplicate registration prevention across multiple permission grants and start calls", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: [] });
  await h.bootWorker();

  await h.grantOrigins(["http://*/*", "https://*/*"]);
  await h.grantOrigins(["http://*/*", "https://*/*"]);
  await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 2, origin: "https://app.example" });

  assert.equal(h.getListeners().onBeforeRequest.length, 1);
});

test("Hotfix Test D: TT_START_MONITORING without host permissions fails safely without injecting scanner", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: [] });
  await h.bootWorker();

  const res = await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  assert.equal(res.ok, false);
  assert.match(res.error, /permission/i);
  assert.equal(h.executedScripts.length, 0);
  assert.deepEqual(h.sessionMap.get("tt_monitored_tabs") || {}, {});
});

test("Hotfix Test E: TT_START_MONITORING with both permissions registers observer, starts monitoring, and injects scanner", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: ["http://*/*", "https://*/*"] });
  await h.bootWorker();

  const res = await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  assert.equal(res.ok, true);
  assert.equal(res.origin, "http://127.0.0.1:4173");
  assert.equal(h.getListeners().onBeforeRequest.length, 1);
  assert.equal(h.executedScripts.length, 1);
  assert.equal(h.sessionMap.get("tt_monitored_tabs")["1"], "http://127.0.0.1:4173");
});

test("Hotfix Test F: service-worker restart with persisted permissions registers webRequest observer during startup", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: ["http://*/*", "https://*/*"] });
  await h.bootWorker();
  await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });

  // Simulate worker sleep & fresh module evaluation (persisted session storage & permissions remain)
  await h.bootWorker();
  assert.equal(h.getListeners().onBeforeRequest.length, 1);
  const state = await h.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.monitored, true);
  assert.equal(state.origin, "http://127.0.0.1:4173");
});

test("Hotfix Test G: permission revocation removes observer, stops monitoring, clears vaults, and preserves alerts/trust", async () => {
  const alertRecord = {
    id: "a1",
    type: "credential_exposure",
    severity: "high",
    sourceOrigin: "http://127.0.0.1:4173",
    destinationOrigin: "http://127.0.0.1:4174",
    sourceType: "localStorage",
    sourceLabel: "access_token",
    candidateKind: "auth_named",
    method: "POST",
    matchType: "exact_hmac_fingerprint",
    timestamp: "2026-12-05T18:30:00.000Z"
  };
  const h = createWebRequestPermissionHarness({
    initialGrantedOrigins: ["http://*/*", "https://*/*"],
    initialAlerts: [alertRecord],
    initialTrusted: { "http://127.0.0.1:4173": ["http://127.0.0.1:4175"] }
  });
  await h.bootWorker();

  await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  const staleHash = "a".repeat(64);
  await h.chrome.storage.session.set({
    tt_fingerprint_vault: { "1": { [staleHash]: { sourceOrigin: "http://127.0.0.1:4173", sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named" } } }
  });

  // Removing an unrelated origin keeps both HTTP/HTTPS intact -> monitoring stays active
  await h.revokeOrigins(["file://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 1);
  assert.equal(h.sessionMap.get("tt_monitored_tabs")["1"], "http://127.0.0.1:4173");

  // Revoking one required pattern stops monitoring, removes observer, clears vaults, keeps alerts & trust
  await h.revokeOrigins(["https://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 0);
  assert.deepEqual(h.sessionMap.get("tt_monitored_tabs"), {});
  assert.deepEqual(h.sessionMap.get("tt_fingerprint_vault"), {});
  assert.ok(h.tabMessages.some(m => m.tabId === 1 && m.msg.type === "TOKEN_TRACE_STOP"));
  assert.equal(h.localMap.get("tt_alerts").length, 1);
  assert.deepEqual(h.localMap.get("tt_trusted_origins"), { "http://127.0.0.1:4173": ["http://127.0.0.1:4175"] });

  const state = await h.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.monitored, false);
});

test("Hotfix Test H: permission regrant allows explicit restart without reusing stale fingerprints", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: ["http://*/*", "https://*/*"] });
  await h.bootWorker();
  await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  await h.chrome.storage.session.set({
    tt_fingerprint_vault: { "1": { ["b".repeat(64)]: { sourceOrigin: "http://127.0.0.1:4173", sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named" } } }
  });

  await h.revokeOrigins(["http://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 0);
  assert.deepEqual(h.sessionMap.get("tt_fingerprint_vault"), {});

  // Regrant both -> observer restored, monitoring still idle until explicitly started, zero stale fingerprints
  await h.grantOrigins(["https://*/*", "http://*/*"]);
  assert.equal(h.getListeners().onBeforeRequest.length, 1);
  assert.deepEqual(h.sessionMap.get("tt_monitored_tabs"), {});

  const restart = await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  assert.equal(restart.ok, true);
  assert.equal((h.sessionMap.get("tt_fingerprint_vault") || {})["1"], undefined);
});

test("Hotfix Test I: existing runtime message handlers preserve contracts", async () => {
  const h = createWebRequestPermissionHarness({ initialGrantedOrigins: ["http://*/*", "https://*/*"] });
  await h.bootWorker();

  const start = await h.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" });
  assert.deepEqual(start, { ok: true, origin: "http://127.0.0.1:4173" });

  const state = await h.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(state.ok, true);
  assert.equal(state.monitored, true);
  assert.equal(state.origin, "http://127.0.0.1:4173");

  const rescan = await h.chrome.runtime.sendMessage({ type: "TT_RESCAN", tabId: 1 });
  assert.deepEqual(rescan, { ok: true });

  const trust = await h.chrome.runtime.sendMessage({
    type: "TT_TRUST_DESTINATION",
    sourceOrigin: "http://127.0.0.1:4173",
    destinationOrigin: "http://127.0.0.1:4174"
  });
  assert.deepEqual(trust, { ok: true });

  const clear = await h.chrome.runtime.sendMessage({ type: "TT_CLEAR_ALERTS" });
  assert.deepEqual(clear, { ok: true });

  const stop = await h.chrome.runtime.sendMessage({ type: "TT_STOP_MONITORING", tabId: 1 });
  assert.deepEqual(stop, { ok: true });
});

