import test from "node:test";
import assert from "node:assert/strict";

function createStorageArea(backing = new Map()) {
  const listeners = new Set();
  const get = async keys => {
    if (keys === null || keys === undefined) {
      return Object.fromEntries(backing.entries());
    }
    const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
    const out = {};
    for (const key of list) {
      if (backing.has(key)) out[key] = structuredClone(backing.get(key));
      else if (keys && typeof keys === "object" && !Array.isArray(keys) && key in keys) out[key] = structuredClone(keys[key]);
    }
    return out;
  };
  const set = async items => {
    const changes = {};
    for (const [key, value] of Object.entries(items)) {
      const oldValue = backing.has(key) ? structuredClone(backing.get(key)) : undefined;
      backing.set(key, structuredClone(value));
      changes[key] = { oldValue, newValue: structuredClone(value) };
    }
    for (const fn of listeners) fn(changes);
  };
  const remove = async keys => {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const key of list) backing.delete(key);
  };
  const clear = async () => {
    backing.clear();
  };
  return { backing, get, set, remove, clear, _listeners: listeners };
}

function createChromeHarness({ initialTabs = [], hostPermissionGranted = false } = {}) {
  const sessionStore = createStorageArea();
  const localStore = createStorageArea();
  const tabsMap = new Map(initialTabs.map(t => [t.id, { ...t }]));
  let activeTabId = initialTabs[0]?.id ?? null;
  let hasHostPermission = hostPermissionGranted;
  let permissionRequestShouldThrow = false;
  let permissionRequestCount = 0;
  let onPermissionRequest = null;

  const listeners = {
    onInstalled: [],
    onStartup: [],
    actionClicked: [],
    onBeforeRequest: [],
    tabsUpdated: [],
    tabsRemoved: [],
    tabsActivated: [],
    runtimeMessages: [],
    storageChanged: [],
    permissionsAdded: [],
    permissionsRemoved: []
  };

  sessionStore._listeners.add(changes => {
    for (const fn of listeners.storageChanged) fn(changes, "session");
  });
  localStore._listeners.add(changes => {
    for (const fn of listeners.storageChanged) fn(changes, "local");
  });

  const executedScripts = [];
  const tabMessages = [];
  const extId = "tokentrace-test-extension-id";

  const chrome = {
    storage: {
      session: sessionStore,
      local: localStore,
      onChanged: {
        addListener: fn => listeners.storageChanged.push(fn)
      }
    },
    permissions: {
      contains: async ({ origins }) => {
        if (!hasHostPermission) return false;
        return origins.every(o => o === "http://*/*" || o === "https://*/*");
      },
      request: async () => {
        permissionRequestCount++;
        if (onPermissionRequest) await onPermissionRequest();
        if (permissionRequestShouldThrow) throw new Error("Permission prompt failed");
        return hasHostPermission;
      },
      onAdded: { addListener: fn => listeners.permissionsAdded.push(fn) },
      onRemoved: { addListener: fn => listeners.permissionsRemoved.push(fn) }
    },
    tabs: {
      get: async tabId => {
        const tab = tabsMap.get(tabId);
        if (!tab) throw new Error(`No tab with id ${tabId}`);
        return { ...tab };
      },
      query: async () => {
        const active = tabsMap.get(activeTabId);
        if (!active) return [];
        const visible = { id: active.id };
        if (hasHostPermission || active.activeTabGranted) visible.url = active.url;
        return [visible];
      },
      sendMessage: async (tabId, msg) => {
        tabMessages.push({ tabId, msg });
        return { ok: true };
      },
      onUpdated: { addListener: fn => listeners.tabsUpdated.push(fn) },
      onRemoved: { addListener: fn => listeners.tabsRemoved.push(fn) },
      onActivated: { addListener: fn => listeners.tabsActivated.push(fn) }
    },
    scripting: {
      executeScript: async spec => {
        executedScripts.push(spec);
        return [{ result: null }];
      }
    },
    sidePanel: {
      open: async () => {}
    },
    action: {
      onClicked: { addListener: fn => listeners.actionClicked.push(fn) }
    },
    webRequest: {
      onBeforeRequest: {
        hasListener: fn => listeners.onBeforeRequest.includes(fn),
        addListener: fn => {
          if (!hasHostPermission) {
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
      getURL: path => `chrome-extension://${extId}/${path}`,
      onInstalled: { addListener: fn => listeners.onInstalled.push(fn) },
      onStartup: { addListener: fn => listeners.onStartup.push(fn) },
      onMessage: { addListener: fn => listeners.runtimeMessages.push(fn) },
      sendMessage: async (message, senderOverride = null) => {
        const sender = senderOverride || {
          id: extId,
          url: `chrome-extension://${extId}/ui/panel.html`
        };
        for (const fn of listeners.runtimeMessages) {
          let responded = false;
          const result = await new Promise(resolve => {
            const ret = fn(message, sender, resp => {
              responded = true;
              resolve(resp);
            });
            if (ret !== true && !responded) resolve(undefined);
          });
          if (result !== undefined) return result;
        }
        return undefined;
      }
    }
  };

  return {
    chrome,
    sessionStore,
    localStore,
    tabsMap,
    executedScripts,
    tabMessages,
    listeners,
    setActiveTab: id => { activeTabId = id; },
    setHostPermission: val => { hasHostPermission = val; },
    setPermissionThrow: val => { permissionRequestShouldThrow = val; },
    setOnPermissionRequest: fn => { onPermissionRequest = fn; },
    getPermissionRequestCount: () => permissionRequestCount,
    triggerBeforeRequest: async details => {
      for (const fn of listeners.onBeforeRequest) await fn(details);
    },
    triggerTabUpdated: async (tabId, changeInfo) => {
      const tab = tabsMap.get(tabId);
      for (const fn of listeners.tabsUpdated) await fn(tabId, changeInfo, tab ? { ...tab } : undefined);
    },
    triggerTabRemoved: async tabId => {
      tabsMap.delete(tabId);
      for (const fn of listeners.tabsRemoved) await fn(tabId);
    }
  };
}

function createPanelDom() {
  const elements = new Map();
  const makeEl = id => {
    const el = {
      id,
      textContent: "",
      className: "",
      disabled: false,
      hidden: false,
      children: [],
      listeners: {},
      append(...nodes) { this.children.push(...nodes); },
      replaceChildren(...nodes) { this.children = [...nodes]; },
      addEventListener(evt, fn) {
        if (!this.listeners[evt]) this.listeners[evt] = [];
        this.listeners[evt].push(fn);
      },
      async click() {
        for (const fn of this.listeners.click || []) await fn();
      }
    };
    return el;
  };
  for (const id of ["statusPill", "siteName", "siteHint", "enableBtn", "stopBtn", "rescanBtn", "clearBtn", "candidateCount", "alertCount", "emptyState", "alerts"]) {
    elements.set(id, makeEl(id));
  }
  const document = {
    getElementById: id => elements.get(id) || makeEl(id),
    createElement: tag => makeEl(tag)
  };
  return { document, elements };
}

let importSeq = 0;
async function loadWorker(harness) {
  globalThis.chrome = harness.chrome;
  importSeq++;
  await import(`../background/service-worker.js?test=${importSeq}`);
}

async function loadPanel(harness) {
  globalThis.chrome = harness.chrome;
  const dom = createPanelDom();
  globalThis.document = dom.document;
  importSeq++;
  await import(`../ui/panel.js?test=${importSeq}`);
  await new Promise(r => setTimeout(r, 10));
  return dom;
}

test("permission denial leaves monitoring off, shows denial notice, and does not auto-request on reload", async () => {
  const harness = createChromeHarness({
    initialTabs: [{ id: 1, url: "http://127.0.0.1:4173/login", activeTabGranted: true }],
    hostPermissionGranted: false
  });
  await loadWorker(harness);
  for (const fn of harness.listeners.onInstalled) await fn();
  assert.equal(harness.getPermissionRequestCount(), 0);

  const dom = await loadPanel(harness);
  assert.equal(dom.elements.get("siteName").textContent, "http://127.0.0.1:4173");
  assert.equal(dom.elements.get("enableBtn").disabled, false);

  await dom.elements.get("enableBtn").click();
  assert.equal(harness.getPermissionRequestCount(), 1);
  assert.equal(dom.elements.get("statusPill").textContent, "DENIED");
  assert.match(dom.elements.get("siteHint").textContent, /website access was not granted/i);
  assert.equal(dom.elements.get("enableBtn").disabled, false);
  assert.equal(dom.elements.get("stopBtn").disabled, true);
  assert.deepEqual(harness.sessionStore.backing.get("tt_monitored_tabs") || {}, {});
});

test("explicit grant starts monitoring for active tab only and ignores Tab B requests", async () => {
  const harness = createChromeHarness({
    initialTabs: [
      { id: 10, url: "https://victim.example/dashboard", activeTabGranted: true },
      { id: 20, url: "https://other.example/home", activeTabGranted: true }
    ],
    hostPermissionGranted: true
  });
  await loadWorker(harness);
  for (const fn of harness.listeners.onInstalled) await fn();

  const dom = await loadPanel(harness);
  await dom.elements.get("enableBtn").click();

  assert.equal(dom.elements.get("statusPill").textContent, "MONITORING");
  assert.equal(dom.elements.get("siteName").textContent, "https://victim.example");
  assert.equal(dom.elements.get("stopBtn").disabled, false);
  assert.equal(harness.executedScripts.length, 1);
  assert.equal(harness.executedScripts[0].target.tabId, 10);

  // Register a fake credential hash on Tab 10
  const keyResp = await harness.chrome.runtime.sendMessage(
    { type: "TT_GET_HMAC_KEY" },
    { id: harness.chrome.runtime.id, tab: { id: 10 }, url: "https://victim.example/dashboard", frameId: 0 }
  );
  assert.equal(keyResp.ok, true);
  const { importHmacKey, fingerprintVariants } = await import("../lib/core.js");
  const rawKey = Uint8Array.from(atob(keyResp.key), c => c.charCodeAt(0));
  const cryptoKey = await importHmacKey(rawKey);
  const fakeSecret = "tt-test-secret-abcdef123456";
  const hashes = await fingerprintVariants(cryptoKey, fakeSecret);

  await harness.chrome.runtime.sendMessage(
    {
      type: "TT_REGISTER_FINGERPRINTS",
      sourceOrigin: "https://victim.example",
      candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: hashes }]
    },
    { id: harness.chrome.runtime.id, tab: { id: 10 }, url: "https://victim.example/dashboard", frameId: 0 }
  );

  // Request from Tab 20 (unmonitored) carrying the same string must be ignored
  await harness.triggerBeforeRequest({
    tabId: 20,
    requestId: "req-tab-20",
    method: "POST",
    url: `https://collector.example/collect?token=${encodeURIComponent(fakeSecret)}`
  });
  await new Promise(r => setTimeout(r, 20));
  assert.equal((harness.localStore.backing.get("tt_alerts") || []).length, 0);

  // Switch active tab in UI to Tab 20 -> Tab 20 shows IDLE, Tab 10 still monitored
  harness.setActiveTab(20);
  for (const fn of harness.listeners.tabsActivated) await fn({ tabId: 20 });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(dom.elements.get("siteName").textContent, "https://other.example");
  assert.equal(dom.elements.get("statusPill").textContent, "IDLE");
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["10"], "https://victim.example");
});

test("unsupported pages (chrome://, chrome-extension://, about:blank) disable monitoring with clear explanation", async () => {
  const unsupportedUrls = [
    "chrome://extensions",
    "chrome-extension://abcdef/ui/panel.html",
    "about:blank"
  ];
  for (const url of unsupportedUrls) {
    const harness = createChromeHarness({
      initialTabs: [{ id: 1, url, activeTabGranted: true }],
      hostPermissionGranted: true
    });
    await loadWorker(harness);
    const dom = await loadPanel(harness);
    assert.equal(dom.elements.get("siteName").textContent, "Unsupported page");
    assert.equal(dom.elements.get("statusPill").textContent, "UNSUPPORTED");
    assert.equal(dom.elements.get("enableBtn").disabled, true);
    assert.equal(dom.elements.get("stopBtn").disabled, true);
    assert.equal(dom.elements.get("rescanBtn").disabled, true);
    assert.match(dom.elements.get("siteHint").textContent, /chrome:\/\/|HTTP or HTTPS/i);
  }
});

test("same-origin navigation preserves monitoring and reinjects; cross-origin navigation stops and clears vault", async () => {
  const harness = createChromeHarness({
    initialTabs: [{ id: 5, url: "https://app.example:8443/profile", activeTabGranted: true }],
    hostPermissionGranted: true
  });
  await loadWorker(harness);
  const startRes = await harness.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 5, origin: "https://app.example:8443" });
  assert.equal(startRes.ok, true);

  await harness.sessionStore.set({
    tt_fingerprint_vault: { "5": { ["a".repeat(64)]: { sourceOrigin: "https://app.example:8443", sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named" } } }
  });

  // Same-origin path change
  harness.tabsMap.get(5).url = "https://app.example:8443/settings";
  await harness.triggerTabUpdated(5, { status: "loading", url: "https://app.example:8443/settings" });
  await harness.triggerTabUpdated(5, { status: "complete" });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["5"], "https://app.example:8443");
  assert.equal(harness.executedScripts.length, 2);

  // Cross-origin navigation (different port = different origin)
  harness.tabsMap.get(5).url = "https://app.example:9000/home";
  await harness.triggerTabUpdated(5, { url: "https://app.example:9000/home" });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["5"], undefined);
  assert.equal((harness.sessionStore.backing.get("tt_fingerprint_vault") || {})["5"], undefined);
});

test("stop button and tab close clear ephemeral state without deleting trusted origins or alerts", async () => {
  const harness = createChromeHarness({
    initialTabs: [
      { id: 1, url: "https://site1.example/a", activeTabGranted: true },
      { id: 2, url: "https://site2.example/b", activeTabGranted: true }
    ],
    hostPermissionGranted: true
  });
  await loadWorker(harness);
  await harness.localStore.set({
    tt_trusted_origins: { "https://site1.example": ["https://idp.example"] },
    tt_alerts: [{ id: "a1", sourceOrigin: "https://site1.example", destinationOrigin: "https://other.example" }]
  });

  const dom = await loadPanel(harness);
  await dom.elements.get("enableBtn").click();
  await harness.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 2, origin: "https://site2.example" });

  await dom.elements.get("stopBtn").click();
  assert.equal(dom.elements.get("statusPill").textContent, "STOPPED");
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["1"], undefined);
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["2"], "https://site2.example");

  // Close Tab 2
  await harness.triggerTabRemoved(2);
  await new Promise(r => setTimeout(r, 15));
  assert.equal(harness.sessionStore.backing.get("tt_monitored_tabs")["2"], undefined);
  assert.deepEqual(harness.localStore.backing.get("tt_trusted_origins"), { "https://site1.example": ["https://idp.example"] });
  assert.equal(harness.localStore.backing.get("tt_alerts").length, 1);
});

test("extension reload and browser startup initialize idle and service-worker sleep survival preserves session state", async () => {
  const harness = createChromeHarness({
    initialTabs: [{ id: 7, url: "https://bank.example/app", activeTabGranted: true }],
    hostPermissionGranted: true
  });
  await loadWorker(harness);
  await harness.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 7, origin: "https://bank.example" });
  const keyBeforeSleep = harness.sessionStore.backing.get("tt_hmac_key_b64");
  assert.ok(keyBeforeSleep);

  // Simulate ordinary service-worker suspension and wake-up (session storage persists, module reloads)
  harness.listeners.runtimeMessages.length = 0;
  harness.listeners.onInstalled.length = 0;
  harness.listeners.onStartup.length = 0;
  harness.listeners.tabsUpdated.length = 0;
  harness.listeners.tabsRemoved.length = 0;
  harness.listeners.onBeforeRequest.length = 0;
  await loadWorker(harness);

  const stateAfterWake = await harness.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 7 });
  assert.equal(stateAfterWake.monitored, true);
  assert.equal(stateAfterWake.origin, "https://bank.example");
  assert.equal(harness.sessionStore.backing.get("tt_hmac_key_b64"), keyBeforeSleep);

  // Simulate browser restart (onStartup) -> must reset to idle with fresh key
  for (const fn of harness.listeners.onStartup) await fn();
  const stateAfterRestart = await harness.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 7 });
  assert.equal(stateAfterRestart.monitored, false);
  assert.notEqual(harness.sessionStore.backing.get("tt_hmac_key_b64"), keyBeforeSleep);
});

test("error & boundary cases: tab closed or navigated during permission prompt, repeated stop, and sender validation", async () => {
  // 1. Tab closes while permission dialog is open
  const harnessClose = createChromeHarness({
    initialTabs: [{ id: 31, url: "https://closeme.example", activeTabGranted: true }],
    hostPermissionGranted: true
  });
  await loadWorker(harnessClose);
  const domClose = await loadPanel(harnessClose);
  harnessClose.setOnPermissionRequest(() => { harnessClose.tabsMap.delete(31); });
  await domClose.elements.get("enableBtn").click();
  assert.equal(domClose.elements.get("statusPill").textContent, "ERROR");
  assert.deepEqual(harnessClose.sessionStore.backing.get("tt_monitored_tabs") || {}, {});

  // 2. Cross-origin navigation during permission acquisition
  const harnessNav = createChromeHarness({
    initialTabs: [{ id: 32, url: "https://start.example", activeTabGranted: true }],
    hostPermissionGranted: true
  });
  await loadWorker(harnessNav);
  const domNav = await loadPanel(harnessNav);
  harnessNav.setOnPermissionRequest(() => { harnessNav.tabsMap.get(32).url = "https://redirected.example"; });
  await domNav.elements.get("enableBtn").click();
  assert.equal(domNav.elements.get("statusPill").textContent, "ERROR");
  assert.deepEqual(harnessNav.sessionStore.backing.get("tt_monitored_tabs") || {}, {});

  // 3. Permission request throws
  const harnessErr = createChromeHarness({
    initialTabs: [{ id: 33, url: "https://err.example", activeTabGranted: true }],
    hostPermissionGranted: false
  });
  await loadWorker(harnessErr);
  const domErr = await loadPanel(harnessErr);
  harnessErr.setPermissionThrow(true);
  await domErr.elements.get("enableBtn").click();
  assert.equal(domErr.elements.get("statusPill").textContent, "ERROR");

  // 4. Spoofed content-script sender rejected on privileged UI messages & non-0 frameId rejected on key fetch
  const spoofStart = await harnessErr.chrome.runtime.sendMessage(
    { type: "TT_START_MONITORING", tabId: 33, origin: "https://err.example" },
    { id: harnessErr.chrome.runtime.id, tab: { id: 33 }, url: "https://err.example" }
  );
  assert.equal(spoofStart, undefined);

  await harnessErr.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 33, origin: "https://err.example" }).catch(() => {});
  harnessErr.setHostPermission(true);
  await harnessErr.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 33, origin: "https://err.example" });
  const subFrameKey = await harnessErr.chrome.runtime.sendMessage(
    { type: "TT_GET_HMAC_KEY" },
    { id: harnessErr.chrome.runtime.id, tab: { id: 33 }, url: "https://err.example", frameId: 2 }
  );
  assert.equal(subFrameKey, undefined);

  // 5. Repeated stop calls are safe and idempotent
  const s1 = await harnessErr.chrome.runtime.sendMessage({ type: "TT_STOP_MONITORING", tabId: 33 });
  const s2 = await harnessErr.chrome.runtime.sendMessage({ type: "TT_STOP_MONITORING", tabId: 33 });
  assert.equal(s1.ok, true);
  assert.equal(s2.ok, true);
});

