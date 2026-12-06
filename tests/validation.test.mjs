import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import { DEMO_DUMMY_TOKEN, createDemoServers } from "../demo/server.mjs";

function createPanelDom() {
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
    append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children = [...items]; },
    addEventListener(evt, fn) {
      if (!this.listeners[evt]) this.listeners[evt] = [];
      this.listeners[evt].push(fn);
    },
    async click() {
      if (this.disabled) return;
      for (const fn of this.listeners.click || []) await fn();
    }
  });
  for (const id of [
    "statusPill", "siteName", "siteHint", "enableBtn", "stopBtn",
    "rescanBtn", "clearBtn", "clearConfirm", "confirmClearBtn", "cancelClearBtn",
    "candidateCount", "alertCount", "emptyState", "emptyTitle", "emptyBody",
    "alerts", "feedbackBanner"
  ]) {
    byId.set(id, makeNode("div", id));
  }
  return {
    byId,
    document: {
      getElementById: id => byId.get(id) || makeNode("div", id),
      createElement: tag => makeNode(tag)
    }
  };
}

function collectText(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  let out = node.textContent || "";
  for (const child of node.children || []) out += " " + collectText(child);
  return out;
}

async function createPipelineHarness({
  tabs = [
    { id: 1, url: "http://127.0.0.1:4173/", localStorage: { access_token: DEMO_DUMMY_TOKEN } },
    { id: 2, url: "https://unrelated.example/home", localStorage: {} }
  ],
  grantedOrigins = ["http://*/*", "https://*/*"]
} = {}) {
  const sessionMap = new Map();
  const localMap = new Map();
  const granted = new Set(grantedOrigins);
  const tabData = new Map(tabs.map(t => [t.id, {
    id: t.id,
    url: t.url,
    ls: new Map(Object.entries(t.localStorage || {})),
    ss: new Map(Object.entries(t.sessionStorage || {})),
    cookie: t.cookie || ""
  }]));
  let activeTabId = tabs[0]?.id ?? 1;

  const storageListeners = [];
  const runtimeMessages = [];
  const onBeforeRequest = [];
  const onInstalled = [];
  const onStartup = [];
  const permissionsAdded = [];
  const permissionsRemoved = [];
  const tabActivated = [];
  const windowFocused = [];
  const sentMessagesLog = [];
  const scannerStateByTab = new Map();
  const extId = "tt-phase5-validation-id";
  const scannerSource = await fs.readFile(new URL("../content/scanner.js", import.meta.url), "utf8");
  const dom = createPanelDom();

  const makeStore = (map, areaName) => ({
    get: async keys => {
      const list = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of list) if (map.has(k)) out[k] = structuredClone(map.get(k));
      return out;
    },
    set: async items => {
      const changes = {};
      for (const [k, v] of Object.entries(items)) {
        changes[k] = { oldValue: map.get(k), newValue: structuredClone(v) };
        map.set(k, structuredClone(v));
      }
      for (const fn of storageListeners) fn(changes, areaName);
    },
    remove: async keys => { for (const k of (Array.isArray(keys) ? keys : [keys])) map.delete(k); },
    clear: async () => map.clear()
  });

  const dispatchRuntime = async (message, senderOverride = null) => {
    const sender = senderOverride || { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
    sentMessagesLog.push({ message: structuredClone(message), senderUrl: sender.url });
    for (const fn of runtimeMessages) {
      let done = false;
      const res = await new Promise(resolve => {
        const ret = fn(message, sender, r => { done = true; resolve(r); });
        if (ret !== true && !done) resolve(undefined);
      });
      if (res !== undefined) return res;
    }
    return undefined;
  };

  function runScannerForTab(tabId) {
    const tab = tabData.get(tabId);
    if (!tab) return;
    const existingSandbox = scannerStateByTab.get(tabId);
    if (existingSandbox) {
      vm.runInNewContext(scannerSource, existingSandbox);
      return;
    }
    const parsed = new URL(tab.url);
    const tabMsgListeners = [];
    const mkStorage = m => ({
      get length() { return m.size; },
      key: i => [...m.keys()][i] ?? null,
      getItem: k => m.get(k) ?? null
    });
    const sandbox = {
      location: { protocol: parsed.protocol, origin: parsed.origin },
      document: { cookie: tab.cookie, hidden: false, addEventListener: () => {} },
      localStorage: mkStorage(tab.ls),
      sessionStorage: mkStorage(tab.ss),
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
          sendMessage: msg => dispatchRuntime(msg, { id: extId, tab: { id: tab.id }, url: tab.url, frameId: 0 }),
          onMessage: { addListener: fn => tabMsgListeners.push(fn) }
        }
      },
      _tabMsgListeners: tabMsgListeners
    };
    sandbox.window = sandbox;
    sandbox.top = sandbox;
    sandbox.globalThis = sandbox;
    scannerStateByTab.set(tabId, sandbox);
    vm.runInNewContext(scannerSource, sandbox);
  }

  const chrome = {
    storage: {
      session: makeStore(sessionMap, "session"),
      local: makeStore(localMap, "local"),
      onChanged: { addListener: fn => storageListeners.push(fn) }
    },
    permissions: {
      contains: async ({ origins = [] }) => origins.every(o => granted.has(o)),
      request: async () => granted.has("http://*/*") && granted.has("https://*/*"),
      onAdded: { addListener: fn => permissionsAdded.push(fn) },
      onRemoved: { addListener: fn => permissionsRemoved.push(fn) }
    },
    tabs: {
      get: async id => {
        const t = tabData.get(id);
        if (!t) throw new Error(`Missing tab ${id}`);
        return { id: t.id, url: t.url };
      },
      query: async () => {
        const t = tabData.get(activeTabId);
        return t ? [{ id: t.id, url: t.url }] : [];
      },
      sendMessage: async (tabId, msg) => {
        const sandbox = scannerStateByTab.get(tabId);
        if (sandbox) for (const fn of sandbox._tabMsgListeners) fn(msg);
        return { ok: true };
      },
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      onActivated: { addListener: fn => tabActivated.push(fn) }
    },
    windows: { onFocusChanged: { addListener: fn => windowFocused.push(fn) } },
    scripting: {
      executeScript: async ({ target }) => {
        runScannerForTab(target.tabId);
        return [{ result: null }];
      }
    },
    sidePanel: { open: async () => {} },
    action: { onClicked: { addListener: () => {} } },
    webRequest: {
      onBeforeRequest: {
        hasListener: fn => onBeforeRequest.includes(fn),
        addListener: fn => {
          if (!granted.has("http://*/*") || !granted.has("https://*/*")) {
            throw new Error("You need to request host permissions in the manifest file in order to be notified about requests from the webRequest API.");
          }
          if (!onBeforeRequest.includes(fn)) onBeforeRequest.push(fn);
        },
        removeListener: fn => {
          const i = onBeforeRequest.indexOf(fn);
          if (i !== -1) onBeforeRequest.splice(i, 1);
        }
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: fn => onInstalled.push(fn) },
      onStartup: { addListener: fn => onStartup.push(fn) },
      onMessage: { addListener: fn => runtimeMessages.push(fn) },
      sendMessage: dispatchRuntime
    }
  };

  let bootSeq = 0;
  let panelMod = null;
  async function bootWorker() {
    runtimeMessages.length = 0;
    onBeforeRequest.length = 0;
    onInstalled.length = 0;
    onStartup.length = 0;
    permissionsAdded.length = 0;
    permissionsRemoved.length = 0;
    globalThis.chrome = chrome;
    bootSeq++;
    await import(`../background/service-worker.js?val=${Date.now()}_${bootSeq}`);
    await new Promise(r => setTimeout(r, 20));
  }

  async function mountUI() {
    globalThis.chrome = chrome;
    globalThis.document = dom.document;
    bootSeq++;
    panelMod = await import(`../ui/panel.js?valPanel=${Date.now()}_${bootSeq}`);
    await new Promise(r => setTimeout(r, 25));
  }

  async function sendRequest(details) {
    for (const fn of [...onBeforeRequest]) await fn(details);
    await new Promise(r => setTimeout(r, 25));
  }

  await bootWorker();
  await mountUI();

  return {
    chrome,
    dom,
    tabData,
    sessionMap,
    localMap,
    sentMessagesLog,
    onBeforeRequest,
    onInstalled,
    onStartup,
    permissionsAdded,
    permissionsRemoved,
    setActiveTab: async id => {
      activeTabId = id;
      for (const fn of tabActivated) await fn({ tabId: id });
      await new Promise(r => setTimeout(r, 20));
    },
    setGranted: async (origins, triggerEvent) => {
      granted.clear();
      for (const o of origins) granted.add(o);
      if (triggerEvent === "added") {
        for (const fn of permissionsAdded) await fn({ origins });
      } else if (triggerEvent === "removed") {
        for (const fn of permissionsRemoved) await fn({ origins });
      }
      await new Promise(r => setTimeout(r, 20));
    },
    bootWorker,
    mountUI,
    sendRequest,
    panelRefresh: () => panelMod.refresh()
  };
}

test("Phase 5 Test A: credential discovery registers HMAC fingerprints without sending raw candidate", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const regMsg = h.sentMessagesLog.find(x => x.message.type === "TT_REGISTER_FINGERPRINTS");
  assert.ok(regMsg);
  assert.equal(regMsg.message.sourceOrigin, "http://127.0.0.1:4173");
  assert.equal(regMsg.message.candidates.length, 1);
  assert.equal(JSON.stringify(regMsg).includes(DEMO_DUMMY_TOKEN), false);
  assert.equal(h.dom.byId.get("candidateCount").textContent, "1");
});

test("Phase 5 Test B (P1): complete URL query exposure creates sanitized alert", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "GET",
    requestId: "p1-query",
    url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`
  });

  const alerts = h.localMap.get("tt_alerts") || [];
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].sourceOrigin, "http://127.0.0.1:4173");
  assert.equal(alerts[0].destinationOrigin, "http://127.0.0.1:4174");
  assert.equal(alerts[0].method, "GET");
});

test("Phase 5 Test C (P2): nested JSON body exposure creates sanitized alert", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const body = new TextEncoder().encode(JSON.stringify({ event: "demo", nested: { session: DEMO_DUMMY_TOKEN } }));
  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "p2-json",
    url: "http://127.0.0.1:4174/collect",
    requestBody: { raw: [{ bytes: body.buffer }] }
  });

  const alerts = h.localMap.get("tt_alerts") || [];
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].method, "POST");
  assert.equal(JSON.stringify(alerts[0]).includes("nested"), false);
});

test("Phase 5 Test D (P3): URL-encoded formData and raw form exposure create sanitized alert", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "p3-formdata",
    url: "http://127.0.0.1:4174/collect",
    requestBody: { formData: { event: ["demo"], token: [DEMO_DUMMY_TOKEN] } }
  });

  const rawForm = new TextEncoder().encode(`event=demo&token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`);
  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "p3-rawform",
    url: "http://127.0.0.1:4174/collect",
    requestBody: { raw: [{ bytes: rawForm.buffer }] }
  });

  assert.equal((h.localMap.get("tt_alerts") || []).length, 2);
});

test("Phase 5 Test E (P4): oversized binary payload (100 KiB + 1 B) skips entire body with zero alerts", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const payload = new Uint8Array(100 * 1024 + 1);
  payload.fill(0xff);
  payload[0] = 0x00;
  payload.set(new TextEncoder().encode(DEMO_DUMMY_TOKEN), 16);

  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "p4-binary",
    url: "http://127.0.0.1:4174/collect",
    requestBody: { raw: [{ bytes: payload.buffer }] }
  });

  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);
});

test("Phase 5 Test F (P9): malformed JSON, invalid UTF-8, control chars, file chunks, missing raw, and requestBody.error produce zero alerts", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const badBodies = [
    { raw: [{ bytes: new TextEncoder().encode(`{"event":"demo","session":${JSON.stringify(DEMO_DUMMY_TOKEN)}`).buffer }] },
    { raw: [{ bytes: new Uint8Array([...new TextEncoder().encode(DEMO_DUMMY_TOKEN), 0xff, 0xfe]).buffer }] },
    { raw: [{ bytes: new TextEncoder().encode(`{"session":${JSON.stringify(DEMO_DUMMY_TOKEN)},"c":"\u0002"}`).buffer }] },
    { raw: [{ file: "/tmp/upload.bin" }] },
    { raw: [{}] },
    { error: "Read failed", raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: DEMO_DUMMY_TOKEN })).buffer }] }
  ];

  for (let i = 0; i < badBodies.length; i++) {
    await h.sendRequest({
      tabId: 1,
      frameId: 0,
      initiator: "http://127.0.0.1:4173",
      method: "POST",
      requestId: `p9-bad-${i}`,
      url: "http://127.0.0.1:4174/collect",
      requestBody: badBodies[i]
    });
  }

  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);
});

test("Phase 5 Test G (P8): exact and canonical matches trigger alerts; substrings, similar, and unsupported transforms do not", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const nonMatching = [
    `prefix-${DEMO_DUMMY_TOKEN}-suffix`,
    DEMO_DUMMY_TOKEN.slice(0, 16),
    `${DEMO_DUMMY_TOKEN.slice(0, -1)}Z`,
    [...DEMO_DUMMY_TOKEN].reverse().join("")
  ];
  for (let i = 0; i < nonMatching.length; i++) {
    await h.sendRequest({
      tabId: 1,
      frameId: 0,
      initiator: "http://127.0.0.1:4173",
      method: "POST",
      requestId: `p8-nonmatch-${i}`,
      url: "http://127.0.0.1:4174/collect",
      requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: nonMatching[i] })).buffer }] }
    });
  }
  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);

  // Base64 canonical representation matches
  const b64 = Buffer.from(DEMO_DUMMY_TOKEN, "utf8").toString("base64");
  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "p8-b64-match",
    url: "http://127.0.0.1:4174/collect",
    requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: b64 })).buffer }] }
  });
  assert.equal((h.localMap.get("tt_alerts") || []).length, 1);
});

test("Phase 5 Test H (P6/P7): exact-origin trust isolation across same-origin, approved, cross-site trust, port, and scheme", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  const mkJsonReq = (id, url) => ({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: id,
    url,
    requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: DEMO_DUMMY_TOKEN })).buffer }] }
  });

  // 1. Same-origin -> no alert
  await h.sendRequest(mkJsonReq("h-same", "http://127.0.0.1:4173/api"));
  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);

  // 4. Destination trusted for ANOTHER source origin -> still alerts for 127.0.0.1:4173
  await h.chrome.runtime.sendMessage({
    type: "TT_TRUST_DESTINATION",
    sourceOrigin: "https://unrelated.example",
    destinationOrigin: "http://127.0.0.1:4174"
  });
  await h.sendRequest(mkJsonReq("h-unapproved", "http://127.0.0.1:4174/collect"));
  assert.equal((h.localMap.get("tt_alerts") || []).length, 1);

  // 3. Approve http://127.0.0.1:4174 for http://127.0.0.1:4173 -> suppresses alert
  await h.chrome.runtime.sendMessage({
    type: "TT_TRUST_DESTINATION",
    sourceOrigin: "http://127.0.0.1:4173",
    destinationOrigin: "http://127.0.0.1:4174"
  });
  await h.sendRequest(mkJsonReq("h-approved", "http://127.0.0.1:4174/collect"));
  assert.equal((h.localMap.get("tt_alerts") || []).length, 1);

  // 5 & 6. Different port or scheme on same hostname -> NOT suppressed -> triggers alerts
  await h.sendRequest(mkJsonReq("h-diffport", "http://127.0.0.1:4175/collect"));
  await h.sendRequest(mkJsonReq("h-diffscheme", "https://127.0.0.1:4174/collect"));
  assert.equal((h.localMap.get("tt_alerts") || []).length, 3);
});

test("Phase 5 Test I (P10): cross-tab isolation keeps Tab A fingerprints and state isolated from Tab B", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  // Tab B sends matching token -> ignored
  await h.sendRequest({
    tabId: 2,
    frameId: 0,
    initiator: "https://unrelated.example",
    method: "GET",
    requestId: "p10-tab2",
    url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`
  });
  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);

  // Switch panel to Tab B -> IDLE, unrelated.example, 0 candidates
  await h.setActiveTab(2);
  assert.equal(h.dom.byId.get("siteName").textContent, "https://unrelated.example");
  assert.equal(h.dom.byId.get("statusPill").textContent, "IDLE");
  assert.equal(h.dom.byId.get("candidateCount").textContent, "0");
});

test("Phase 5 Test J: snapshot replacement on logout/rotation prevents stale candidate matching", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  // Remove token (logout) and rescan
  h.tabData.get(1).ls.clear();
  await h.dom.byId.get("rescanBtn").click();
  await new Promise(r => setTimeout(r, 35));
  assert.equal(h.dom.byId.get("candidateCount").textContent, "0");

  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "GET",
    requestId: "j-after-logout",
    url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`
  });
  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);
});

test("Phase 5 Test K: full lifecycle across start, stop, permission revoke/regrant, reload, and SW sleep survival", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));
  assert.equal(h.dom.byId.get("statusPill").textContent, "MONITORING");

  // Service-worker sleep survival preserves session key, monitoring, and vault
  await h.bootWorker();
  const stateAfterWake = await h.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: 1 });
  assert.equal(stateAfterWake.monitored, true);
  assert.equal(stateAfterWake.candidateCount, 1);

  // Revoke -> stops monitoring and clears vault
  await h.setGranted(["http://*/*"], "removed");
  assert.equal(h.onBeforeRequest.length, 0);
  assert.deepEqual(h.sessionMap.get("tt_fingerprint_vault"), {});

  // Regrant -> observer restores, monitoring stays idle until explicit start
  await h.setGranted(["http://*/*", "https://*/*"], "added");
  assert.equal(h.onBeforeRequest.length, 1);
  await h.panelRefresh();
  assert.equal(h.dom.byId.get("statusPill").textContent, "IDLE");

  // Explicit restart -> works cleanly; Stop -> clears state; onInstalled (reload) -> starts idle
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));
  assert.equal(h.dom.byId.get("statusPill").textContent, "MONITORING");

  await h.dom.byId.get("stopBtn").click();
  assert.equal(h.dom.byId.get("statusPill").textContent, "STOPPED");

  for (const fn of h.onInstalled) await fn();
  assert.equal(h.sessionMap.get("tt_fingerprint_vault"), undefined);
});

test("Phase 5 Test L: alert sanitization and zero secret/hash exposure across alerts, storage, and rendered UI", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  await h.sendRequest({
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "GET",
    requestId: "l-sanitize",
    url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`
  });
  await new Promise(r => setTimeout(r, 25));

  const serializedLocal = JSON.stringify(Object.fromEntries(h.localMap.entries()));
  const renderedText = collectText(h.dom.byId.get("alerts"));
  for (const text of [serializedLocal, renderedText]) {
    assert.equal(text.includes(DEMO_DUMMY_TOKEN), false);
    assert.equal(text.includes(encodeURIComponent(DEMO_DUMMY_TOKEN)), false);
    assert.equal(text.includes("/collect"), false);
    assert.doesNotMatch(text, /[a-f0-9]{64}/i);
  }
});

test("Phase 5 Test M: real demo/server.mjs binds strictly to 127.0.0.1 and logs metadata only", async () => {
  const logs = [];
  const demo = createDemoServers({ victimPort: 0, receiverPort: 0, log: msg => logs.push(msg) });
  const { victimOrigin, receiverOrigin } = await demo.start();
  try {
    assert.match(victimOrigin, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.match(receiverOrigin, /^http:\/\/127\.0\.0\.1:\d+$/);

    const html = await (await fetch(victimOrigin)).text();
    for (const id of ["leakQuery", "leakJson", "leakEncoded", "leakBinary", "safe", "leakSimilar", "leakMalformedJson"]) {
      assert.ok(html.includes(id), `Missing demo button ${id}`);
    }

    await fetch(`${receiverOrigin}/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}`);
    await fetch(`${receiverOrigin}/collect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event: "demo", nested: { session: DEMO_DUMMY_TOKEN } }) });
    await fetch(`${receiverOrigin}/collect`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ event: "demo", token: DEMO_DUMMY_TOKEN }) });
    const bin = new Uint8Array(100 * 1024 + 1);
    bin.fill(0xff);
    bin.set(new TextEncoder().encode(DEMO_DUMMY_TOKEN), 16);
    await fetch(`${receiverOrigin}/collect`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: bin });
    await fetch(`${receiverOrigin}/collect`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event: "heartbeat", count: 1 }) });

    assert.equal(logs.length, 5);
    const joined = logs.join("\n");
    assert.equal(joined.includes(DEMO_DUMMY_TOKEN), false);
    assert.equal(joined.includes(encodeURIComponent(DEMO_DUMMY_TOKEN)), false);
    assert.equal(joined.includes("?token="), false);
    assert.match(joined, /102401 bytes received/);
  } finally {
    await demo.close();
  }
});

test("Phase 5 Test N: panel displays active website, updates candidateCount, and blocks stale async state overwrite", async () => {
  const h = await createPipelineHarness();
  assert.equal(h.dom.byId.get("siteName").textContent, "http://127.0.0.1:4173");
  assert.equal(h.dom.byId.get("candidateCount").textContent, "0");

  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));
  assert.equal(h.dom.byId.get("candidateCount").textContent, "1");

  const stalePromise = h.panelRefresh();
  await h.setActiveTab(2);
  await stalePromise;
  assert.equal(h.dom.byId.get("siteName").textContent, "https://unrelated.example");
  assert.equal(h.dom.byId.get("statusPill").textContent, "IDLE");
});

test("Phase 5 Test O: consecutive negative-control suite produces zero findings and zero errors", async () => {
  const h = await createPipelineHarness();
  await h.dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 35));

  // P4 oversized binary
  const bin = new Uint8Array(100 * 1024 + 1);
  bin.fill(0xff);
  bin.set(new TextEncoder().encode(DEMO_DUMMY_TOKEN), 16);
  await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "o-p4", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: bin.buffer }] } });

  // P5 benign telemetry
  await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "o-p5", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ event: "heartbeat", count: 1 })).buffer }] } });

  // P8 similar non-matching value
  await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "o-p8", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: `${DEMO_DUMMY_TOKEN.slice(0, -1)}Z` })).buffer }] } });

  // P9 malformed JSON
  await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "o-p9", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(`{"session":${JSON.stringify(DEMO_DUMMY_TOKEN)}`).buffer }] } });

  // P10 unrelated tab
  await h.sendRequest({ tabId: 2, frameId: 0, initiator: "https://unrelated.example", method: "GET", requestId: "o-p10", url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(DEMO_DUMMY_TOKEN)}` });

  // P6 approved destination
  await h.chrome.runtime.sendMessage({ type: "TT_TRUST_DESTINATION", sourceOrigin: "http://127.0.0.1:4173", destinationOrigin: "http://127.0.0.1:4174" });
  await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "o-p6", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: DEMO_DUMMY_TOKEN })).buffer }] } });

  assert.equal((h.localMap.get("tt_alerts") || []).length, 0);
  assert.equal(h.dom.byId.get("alertCount").textContent, "0");
});

test("Phase 5 Revised Track A: Base64, URL path, and preflighted CORS scenarios detect canary without leaking into logs", async () => {
  const logs = [];
  const demo = createDemoServers({ victimPort: 0, receiverPort: 0, log: msg => logs.push(msg) });
  const { victimOrigin, receiverOrigin } = await demo.start();
  try {
    const html = await (await fetch(victimOrigin)).text();
    for (const id of ["leakBase64", "leakPath", "leakCors", "runTrackAReplay", "labSessionId"]) {
      assert.ok(html.includes(id), `Missing Track A demo element ${id}`);
    }

    // Verify OPTIONS preflight succeeds with exact victimOrigin and zero token logs
    const preflight = await fetch(`${receiverOrigin}/collect`, {
      method: "OPTIONS",
      headers: { Origin: victimOrigin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "Content-Type, X-TokenTrace-Replay" }
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), victimOrigin);

    const b64 = Buffer.from(DEMO_DUMMY_TOKEN, "utf8").toString("base64");
    const b64Url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    await fetch(`${receiverOrigin}/collect/${b64Url}`, { method: "GET", headers: { Origin: victimOrigin } });
    await fetch(`${receiverOrigin}/collect`, { method: "POST", headers: { Origin: victimOrigin, "Content-Type": "application/json", "X-TokenTrace-Replay": "track-a" }, body: JSON.stringify({ event: "demo-cors", session: DEMO_DUMMY_TOKEN }) });

    const joinedLogs = logs.join("\n");
    assert.equal(joinedLogs.includes(DEMO_DUMMY_TOKEN), false);
    assert.equal(joinedLogs.includes(b64Url), false);
    assert.match(joinedLogs, /\/collect\/\[redacted-segment\]/);

    // Extension detection pipeline distinguishes CORS preflight (no alert) vs Base64/Path/CORS POST (3 sanitized alerts)
    const h = await createPipelineHarness();
    await h.dom.byId.get("enableBtn").click();
    await new Promise(r => setTimeout(r, 35));

    // Preflight OPTIONS produces zero alerts
    await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "OPTIONS", requestId: "t5-opt", url: "http://127.0.0.1:4174/collect" });
    assert.equal((h.localMap.get("tt_alerts") || []).length, 0);

    // Base64 POST produces sanitized alert
    await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "t5-b64", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ event: "demo-base64", encoded: b64 })).buffer }] } });
    // URL Path GET produces sanitized alert
    await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "GET", requestId: "t5-path", url: `http://127.0.0.1:4174/collect/${b64Url}` });
    // Actual CORS POST produces sanitized alert
    await h.sendRequest({ tabId: 1, frameId: 0, initiator: "http://127.0.0.1:4173", method: "POST", requestId: "t5-cors", url: "http://127.0.0.1:4174/collect", requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ event: "demo-cors", session: DEMO_DUMMY_TOKEN })).buffer }] } });

    const alerts = h.localMap.get("tt_alerts") || [];
    assert.equal(alerts.length, 3);
    const alertBlob = JSON.stringify(alerts);
    assert.equal(alertBlob.includes(DEMO_DUMMY_TOKEN), false);
    assert.equal(alertBlob.includes(b64), false);
    assert.equal(alertBlob.includes(b64Url), false);
    assert.doesNotMatch(alertBlob, /[a-f0-9]{64}/i);
  } finally {
    await demo.close();
  }
});

