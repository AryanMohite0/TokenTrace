import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {
  filterAlertsForOrigin,
  formatMatchType,
  formatTimestamp,
  getFindingExplanation,
  isDestinationTrusted,
  normalizeSeverity
} from "../ui/panel-helpers.js";

function createDom() {
  const byId = new Map();
  const makeNode = (tagName, id = "") => {
    const node = {
      tagName: tagName.toUpperCase(),
      id,
      type: "",
      textContent: "",
      className: "",
      disabled: false,
      hidden: false,
      children: [],
      listeners: {},
      append(...items) {
        for (const item of items) this.children.push(item);
      },
      replaceChildren(...items) {
        this.children = [...items];
      },
      addEventListener(event, fn) {
        if (!this.listeners[event]) this.listeners[event] = [];
        this.listeners[event].push(fn);
      },
      async click() {
        if (this.disabled) return;
        for (const fn of this.listeners.click || []) await fn();
      }
    };
    return node;
  };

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

function findNodes(node, predicate, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (predicate(node)) acc.push(node);
  for (const child of node.children || []) findNodes(child, predicate, acc);
  return acc;
}

let panelSeq = 0;
async function mountPanel({
  activeTab = { id: 1, url: "https://app.example/dashboard" },
  hasPermission = true,
  permissionRequestResult = true,
  stateResponse = { ok: true, monitored: false, origin: null, candidateCount: 0, alerts: [] },
  trustedOrigins = {},
  rejectSendMessage = false,
  customSendMessage = null
} = {}) {
  const dom = createDom();
  const sentMessages = [];
  const storageListeners = [];
  const tabActivatedListeners = [];
  const windowFocusListeners = [];
  let currentTab = activeTab ? { ...activeTab } : null;
  let currentState = stateResponse;
  let currentTrusted = structuredClone(trustedOrigins);

  globalThis.document = dom.document;
  globalThis.chrome = {
    tabs: {
      query: async () => (currentTab ? [{ ...currentTab }] : []),
      sendMessage: async (tabId, msg) => {
        sentMessages.push({ target: "tab", tabId, msg });
        return { ok: true };
      },
      onActivated: { addListener: fn => tabActivatedListeners.push(fn) },
      onUpdated: { addListener: () => {} }
    },
    windows: {
      onFocusChanged: { addListener: fn => windowFocusListeners.push(fn) }
    },
    permissions: {
      contains: async () => hasPermission,
      request: async () => permissionRequestResult
    },
    storage: {
      local: {
        get: async key => (key === "tt_trusted_origins" ? { tt_trusted_origins: structuredClone(currentTrusted) } : {})
      },
      onChanged: { addListener: fn => storageListeners.push(fn) }
    },
    runtime: {
      sendMessage: async msg => {
        sentMessages.push({ target: "runtime", msg });
        if (rejectSendMessage) throw new Error("Background unreachable");
        if (customSendMessage) return customSendMessage(msg, { currentTrusted, setTrusted: t => { currentTrusted = t; }, currentState, setState: s => { currentState = s; } });
        if (msg.type === "TT_GET_STATE") return currentState;
        return { ok: true };
      }
    }
  };

  panelSeq++;
  const mod = await import(`../ui/panel.js?panelTest=${panelSeq}`);
  await new Promise(r => setTimeout(r, 15));
  return {
    dom,
    mod,
    sentMessages,
    setTab: t => { currentTab = t; },
    setState: s => { currentState = s; },
    setTrusted: t => { currentTrusted = t; },
    triggerTabActivated: async () => {
      for (const fn of tabActivatedListeners) await fn({});
      await new Promise(r => setTimeout(r, 15));
    },
    triggerWindowFocus: async windowId => {
      for (const fn of windowFocusListeners) await fn(windowId);
      await new Promise(r => setTimeout(r, 15));
    }
  };
}

const sampleAlert = {
  id: "alert-1",
  type: "credential_exposure",
  severity: "high",
  title: "Login credential exposure detected",
  sourceOrigin: "https://app.example",
  sourceType: "localStorage",
  sourceLabel: "access_token",
  candidateKind: "auth_named",
  destinationOrigin: "https://collector.example",
  method: "POST",
  requestId: "internal-req-999",
  matchType: "exact_hmac_fingerprint",
  timestamp: "2026-12-05T18:30:00.000Z"
};

test("Phase 4 Test A: alert rendering shows required evidence fields and calm title without requestId", async () => {
  const { dom } = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [sampleAlert] }
  });
  const text = collectText(dom.byId.get("alerts"));
  assert.match(text, /Potential credential exposure/);
  assert.match(text, /HIGH PRIORITY/);
  assert.match(text, /https:\/\/app\.example/);
  assert.match(text, /https:\/\/collector\.example/);
  assert.match(text, /POST/);
  assert.match(text, /localStorage/);
  assert.match(text, /access_token/);
  assert.match(text, /Exact HMAC fingerprint/);
  assert.equal(text.includes("internal-req-999"), false);
  assert.equal(dom.byId.get("emptyState").hidden, true);
});

test("Phase 4 Test B: safe DOM construction treats HTML-like metadata as text and avoids innerHTML", async () => {
  const panelSource = await fs.readFile(new URL("../ui/panel.js", import.meta.url), "utf8");
  assert.equal(panelSource.includes("innerHTML"), false);

  const xssAlert = {
    ...sampleAlert,
    destinationOrigin: "<img src=x onerror=alert(1)>",
    sourceLabel: "<script>evil()</script>"
  };
  const { dom } = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [xssAlert] }
  });
  const imgs = findNodes(dom.byId.get("alerts"), n => n.tagName === "IMG" || n.tagName === "SCRIPT");
  assert.equal(imgs.length, 0);
  const text = collectText(dom.byId.get("alerts"));
  assert.ok(text.includes("<img src=x onerror=alert(1)>"));
  assert.ok(text.includes("<script>evil()</script>"));
});

test("Phase 4 Test C: candidate classification explanations distinguish high_entropy from auth_named without claiming compromise", async () => {
  const highEntropyExp = getFindingExplanation("high_entropy_candidate");
  const authExp = getFindingExplanation("auth_named");
  assert.match(highEntropyExp.confidenceNote, /entropy heuristics|ordinary identifier/i);
  assert.match(authExp.confidenceNote, /does not prove the token is valid/i);
  assert.equal(/account takeover|session hijacked/i.test(highEntropyExp.summary + authExp.summary), false);
});

test("Phase 4 Test D: active-site isolation filters alerts strictly by exact sourceOrigin", async () => {
  const otherOriginAlert = { ...sampleAlert, id: "alert-2", sourceOrigin: "https://other.example" };
  assert.equal(filterAlertsForOrigin([sampleAlert, otherOriginAlert], "https://app.example").length, 1);
  assert.equal(filterAlertsForOrigin([sampleAlert, otherOriginAlert], "https://app.example:8443").length, 0);

  const mounted = await mountPanel({
    activeTab: { id: 1, url: "https://app.example/home" },
    stateResponse: { ok: true, monitored: false, origin: null, candidateCount: 0, alerts: [sampleAlert, otherOriginAlert] }
  });
  assert.equal(mounted.dom.byId.get("alertCount").textContent, "1");
  assert.equal(collectText(mounted.dom.byId.get("alerts")).includes("https://other.example"), false);

  // Switch to third site with zero findings -> shows 0 site findings without deleting stored history
  mounted.setTab({ id: 2, url: "https://clean.example/" });
  await mounted.triggerTabActivated();
  assert.equal(mounted.dom.byId.get("alertCount").textContent, "0");
  assert.equal(mounted.dom.byId.get("emptyState").hidden, false);
});

test("Phase 4 Test E: empty states for idle, monitoring, and unsupported never claim complete protection", async () => {
  const idle = await mountPanel({
    stateResponse: { ok: true, monitored: false, origin: null, candidateCount: 0, alerts: [] }
  });
  assert.equal(idle.dom.byId.get("statusPill").textContent, "IDLE");
  assert.equal(idle.dom.byId.get("emptyTitle").textContent, "No matching exposure observed");
  assert.match(idle.dom.byId.get("emptyBody").textContent, /does not prove that no credential exposure occurred/i);

  const monitoring = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 2, alerts: [] }
  });
  assert.equal(monitoring.dom.byId.get("statusPill").textContent, "MONITORING");
  assert.match(monitoring.dom.byId.get("emptyBody").textContent, /does not prove/i);

  const unsupported = await mountPanel({
    activeTab: { id: 3, url: "chrome://extensions" }
  });
  assert.equal(unsupported.dom.byId.get("statusPill").textContent, "UNSUPPORTED");
  assert.equal(unsupported.dom.byId.get("emptyTitle").textContent, "Monitoring unavailable on this page");
  assert.equal(unsupported.dom.byId.get("enableBtn").disabled, true);
  assert.equal(unsupported.dom.byId.get("stopBtn").disabled, true);

  for (const text of [idle.dom.byId.get("emptyBody").textContent, monitoring.dom.byId.get("siteHint").textContent]) {
    assert.equal(/protected|all requests are secure|no credentials were leaked/i.test(text), false);
  }
});

test("Phase 4 Test F: monitoring controls enforce Stop availability, denial feedback, and failed start handling", async () => {
  const denied = await mountPanel({
    hasPermission: false,
    permissionRequestResult: false
  });
  assert.equal(denied.dom.byId.get("enableBtn").disabled, false);
  assert.equal(denied.dom.byId.get("stopBtn").disabled, true);
  await denied.dom.byId.get("enableBtn").click();
  assert.equal(denied.dom.byId.get("statusPill").textContent, "DENIED");
  assert.match(denied.dom.byId.get("siteHint").textContent, /not granted/i);
  assert.equal(denied.dom.byId.get("stopBtn").disabled, true);

  const failedStart = await mountPanel({
    hasPermission: true,
    permissionRequestResult: true,
    customSendMessage: msg => {
      if (msg.type === "TT_GET_STATE") return { ok: true, monitored: false, origin: null, candidateCount: 0, alerts: [] };
      if (msg.type === "TT_START_MONITORING") return { ok: false, error: "Tab origin mismatch" };
      return { ok: true };
    }
  });
  await failedStart.dom.byId.get("enableBtn").click();
  assert.notEqual(failedStart.dom.byId.get("statusPill").textContent, "MONITORING");
  assert.equal(failedStart.dom.byId.get("statusPill").textContent, "ERROR");
  assert.match(failedStart.dom.byId.get("siteHint").textContent, /Tab origin mismatch/);
});

test("Phase 4 Test G: trust confirmation requires confirm step and waits for { ok: true }", async () => {
  const mounted = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [sampleAlert] },
    customSendMessage: (msg, ctx) => {
      if (msg.type === "TT_GET_STATE") return ctx.currentState;
      if (msg.type === "TT_TRUST_DESTINATION") {
        ctx.setTrusted({ [msg.sourceOrigin]: [msg.destinationOrigin] });
        return { ok: true };
      }
      return { ok: true };
    }
  });

  const alertsEl = mounted.dom.byId.get("alerts");
  const trustBtn = findNodes(alertsEl, n => n.className === "trust-button")[0];
  const confirmBox = findNodes(alertsEl, n => n.className === "confirm-box")[0];
  const confirmBtn = findNodes(confirmBox, n => n.textContent === "Confirm trust")[0];
  const cancelBtn = findNodes(confirmBox, n => n.textContent === "Cancel")[0];

  assert.equal(confirmBox.hidden, true);
  await trustBtn.click();
  assert.equal(confirmBox.hidden, false);

  // Cancel must not send TT_TRUST_DESTINATION
  await cancelBtn.click();
  assert.equal(confirmBox.hidden, true);
  assert.equal(mounted.sentMessages.some(m => m.msg.type === "TT_TRUST_DESTINATION"), false);

  // Confirm sends TT_TRUST_DESTINATION and refreshes trusted badge
  await trustBtn.click();
  await confirmBtn.click();
  assert.equal(mounted.sentMessages.some(m => m.msg.type === "TT_TRUST_DESTINATION"), true);
  const badge = findNodes(mounted.dom.byId.get("alerts"), n => n.className === "trusted-badge")[0];
  assert.ok(badge);
  assert.match(badge.textContent, /Trusted for this site/);
});

test("Phase 4 Test H: trust is scoped per exact source origin and handles failures safely", async () => {
  assert.equal(isDestinationTrusted({ "https://app.example": ["https://collector.example"] }, "https://app.example", "https://collector.example"), true);
  assert.equal(isDestinationTrusted({ "https://app.example": ["https://collector.example"] }, "https://other.example", "https://collector.example"), false);

  // Already trusted on app.example -> shows trusted badge; same destination on other.example -> still offers trust button
  const otherAlert = { ...sampleAlert, id: "alert-other", sourceOrigin: "https://other.example" };
  const mounted = await mountPanel({
    activeTab: { id: 2, url: "https://other.example/" },
    trustedOrigins: { "https://app.example": ["https://collector.example"] },
    stateResponse: { ok: true, monitored: true, origin: "https://other.example", candidateCount: 1, alerts: [otherAlert] },
    customSendMessage: msg => {
      if (msg.type === "TT_GET_STATE") return { ok: true, monitored: true, origin: "https://other.example", candidateCount: 1, alerts: [otherAlert] };
      if (msg.type === "TT_TRUST_DESTINATION") return { ok: false, error: "Storage error" };
      return { ok: true };
    }
  });

  const alertsEl = mounted.dom.byId.get("alerts");
  assert.equal(findNodes(alertsEl, n => n.className === "trusted-badge").length, 0);
  const trustBtn = findNodes(alertsEl, n => n.className === "trust-button")[0];
  const confirmBtn = findNodes(alertsEl, n => n.textContent === "Confirm trust")[0];
  await trustBtn.click();
  await confirmBtn.click();

  const errFeedback = findNodes(alertsEl, n => n.className.includes("error"))[0];
  assert.ok(errFeedback);
  assert.match(errFeedback.textContent, /Storage error/);
});

test("Phase 4 Test I: clear history asks confirmation, preserves history on cancel, and clears on confirm", async () => {
  const mounted = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [sampleAlert] },
    customSendMessage: (msg, ctx) => {
      if (msg.type === "TT_GET_STATE") return ctx.currentState;
      if (msg.type === "TT_CLEAR_ALERTS") {
        ctx.setState({ ...ctx.currentState, alerts: [] });
        return { ok: true };
      }
      return { ok: true };
    }
  });

  await mounted.dom.byId.get("clearBtn").click();
  assert.equal(mounted.dom.byId.get("clearConfirm").hidden, false);

  await mounted.dom.byId.get("cancelClearBtn").click();
  assert.equal(mounted.dom.byId.get("clearConfirm").hidden, true);
  assert.equal(mounted.sentMessages.some(m => m.msg.type === "TT_CLEAR_ALERTS"), false);
  assert.equal(mounted.dom.byId.get("alertCount").textContent, "1");

  await mounted.dom.byId.get("clearBtn").click();
  await mounted.dom.byId.get("confirmClearBtn").click();
  assert.equal(mounted.sentMessages.some(m => m.msg.type === "TT_CLEAR_ALERTS"), true);
  assert.equal(mounted.dom.byId.get("alertCount").textContent, "0");
  assert.match(mounted.dom.byId.get("feedbackBanner").textContent, /Trusted destinations remain unchanged/);
});

test("Phase 4 Test J: resilient against invalid metadata, missing fields, and rejected runtime messages", async () => {
  assert.equal(formatTimestamp("not-a-date"), "Time unavailable");
  assert.equal(formatTimestamp(null), "Time unavailable");
  assert.deepEqual(normalizeSeverity("extreme"), { level: "unknown", badge: "UNSPECIFIED PRIORITY" });
  assert.equal(formatMatchType(""), "Fingerprint match");

  const weirdAlert = {
    sourceOrigin: "https://app.example",
    destinationOrigin: `https://${"a".repeat(200)}.example`,
    method: "POST",
    sourceType: "localStorage",
    candidateKind: "unknown_kind",
    severity: "unexpected",
    timestamp: "invalid-timestamp"
  };

  const mounted = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [weirdAlert] }
  });
  const text = collectText(mounted.dom.byId.get("alerts"));
  assert.match(text, /Time unavailable/);
  assert.match(text, /credential_value/);
  assert.match(text, /UNSPECIFIED PRIORITY/);

  // Malformed missing alerts array & rejected runtime.sendMessage do not throw
  await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 0, alerts: null }
  });
  const rejected = await mountPanel({ rejectSendMessage: true });
  assert.equal(rejected.dom.byId.get("statusPill").textContent, "ERROR");
  assert.match(rejected.dom.byId.get("siteHint").textContent, /Could not retrieve/);
});

test("Phase 4 Test K: rendered UI contains zero fake credentials, request bodies, or 64-hex HMAC fingerprints", async () => {
  const fakeToken = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";
  const fakeHash = "deadbeef".repeat(8);
  const { dom } = await mountPanel({
    stateResponse: { ok: true, monitored: true, origin: "https://app.example", candidateCount: 1, alerts: [sampleAlert] }
  });
  const renderedText = collectText(dom.byId.get("alerts")) + " " + dom.byId.get("siteHint").textContent;
  assert.equal(renderedText.includes(fakeToken), false);
  assert.equal(renderedText.includes(fakeHash), false);
  assert.doesNotMatch(renderedText, /[a-f0-9]{64}/i);
});

test("Phase 4 Test L: HTML/CSS enforce keyboard accessibility, semantic structure, aria-live, and narrow layout", async () => {
  const html = await fs.readFile(new URL("../ui/panel.html", import.meta.url), "utf8");
  const css = await fs.readFile(new URL("../ui/panel.css", import.meta.url), "utf8");

  // Every <button> has an explicit type="button"
  const buttons = html.match(/<button\b[^>]*>/g) || [];
  assert.ok(buttons.length >= 6);
  for (const btn of buttons) assert.match(btn, /type="button"/);

  // Semantic headings and aria-live feedback regions
  assert.match(html, /<h1 id="siteName">/);
  assert.match(html, /<h2 id="findingsHeading">/);
  assert.match(html, /aria-live="polite"/);

  // No remote fonts, CDNs, or external scripts
  assert.equal(/https?:\/\//i.test(html), false);
  assert.equal(/https?:\/\//i.test(css), false);

  // Focus visibility, narrow layout wrapping, and non-color state indicators
  assert.match(css, /:focus-visible/);
  assert.match(css, /overflow-wrap:anywhere/);
  assert.match(css, /overflow-x:hidden/);
  assert.match(css, /min-width:280px/);
});

test("Diagnostic Regression 1: tab/window switches and out-of-order async state responses never leak Tab 1 origin onto Tab 2", async () => {
  let resolveTab1;
  const mounted = await mountPanel({
    activeTab: { id: 1, url: "https://kissanime.com.cy/home" },
    customSendMessage: msg => {
      if (msg.type === "TT_GET_STATE" && msg.tabId === 1) {
        return new Promise(resolve => {
          resolveTab1 = () => resolve({ ok: true, monitored: true, origin: "https://kissanime.com.cy", candidateCount: 0, alerts: [] });
        });
      }
      if (msg.type === "TT_GET_STATE" && msg.tabId === 2) {
        return { ok: true, monitored: false, origin: null, candidateCount: 0, alerts: [] };
      }
      return { ok: true };
    }
  });

  // Trigger a slow Tab 1 refresh, then immediately switch window/tab to Tab 2 (127.0.0.1:4173)
  const slowRefresh = mounted.mod.refresh();
  await new Promise(r => setTimeout(r, 5));
  mounted.setTab({ id: 2, url: "http://127.0.0.1:4173/" });
  await mounted.triggerWindowFocus(10);

  // Now resolve the older Tab 1 async state response AFTER Tab 2 has rendered
  if (resolveTab1) resolveTab1();
  await slowRefresh;
  await new Promise(r => setTimeout(r, 10));

  assert.equal(mounted.dom.byId.get("siteName").textContent, "http://127.0.0.1:4173");
  assert.equal(mounted.dom.byId.get("statusPill").textContent, "IDLE");
  assert.equal(mounted.dom.byId.get("candidateCount").textContent, "0");
});

test("Diagnostic Regression 2: enabling monitoring on demo page injects scanner, registers localStorage.access_token, and updates candidateCount to 1", async () => {
  const sessionMap = new Map();
  const localMap = new Map();
  const storageListeners = [];
  const runtimeListeners = [];
  const extId = "tt-diag-ext-id";
  const dummyToken = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";

  const tabsMap = new Map([
    [1, { id: 1, url: "https://kissanime.com.cy/watch" }],
    [2, { id: 2, url: "http://127.0.0.1:4173/" }]
  ]);
  let activeTabId = 1;
  const dom = createDom();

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

  const listeners = { onBeforeRequest: [] };
  const scannerSource = await fs.readFile(new URL("../content/scanner.js", import.meta.url), "utf8");

  const dispatchRuntime = async (message, senderOverride = null) => {
    const sender = senderOverride || { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
    for (const fn of runtimeListeners) {
      let done = false;
      const res = await new Promise(resolve => {
        const ret = fn(message, sender, r => { done = true; resolve(r); });
        if (ret !== true && !done) resolve(undefined);
      });
      if (res !== undefined) return res;
    }
    return undefined;
  };

  globalThis.document = dom.document;
  globalThis.chrome = {
    storage: {
      session: makeStore(sessionMap, "session"),
      local: makeStore(localMap, "local"),
      onChanged: { addListener: fn => storageListeners.push(fn) }
    },
    permissions: {
      contains: async () => true,
      request: async () => true,
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get: async id => ({ ...tabsMap.get(id) }),
      query: async () => [{ ...tabsMap.get(activeTabId) }],
      sendMessage: async () => ({ ok: true }),
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      onActivated: { addListener: () => {} }
    },
    windows: { onFocusChanged: { addListener: () => {} } },
    scripting: {
      executeScript: async ({ target }) => {
        const tab = tabsMap.get(target.tabId);
        const tabUrl = new URL(tab.url);
        const lsData = new Map(tab.id === 2 ? [["access_token", dummyToken]] : []);
        const ssData = new Map();
        const mkStorage = m => ({
          get length() { return m.size; },
          key: i => [...m.keys()][i] ?? null,
          getItem: k => m.get(k) ?? null
        });
        const sandbox = {
          location: { protocol: tabUrl.protocol, origin: tabUrl.origin },
          document: { cookie: "", hidden: false, addEventListener: () => {} },
          localStorage: mkStorage(lsData),
          sessionStorage: mkStorage(ssData),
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
    webRequest: {
      onBeforeRequest: {
        hasListener: fn => listeners.onBeforeRequest.includes(fn),
        addListener: fn => { if (!listeners.onBeforeRequest.includes(fn)) listeners.onBeforeRequest.push(fn); },
        removeListener: () => {}
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: fn => runtimeListeners.push(fn) },
      sendMessage: dispatchRuntime
    }
  };

  await import(`../background/service-worker.js?diag=${Date.now()}`);
  panelSeq++;
  const panelMod = await import(`../ui/panel.js?diagPanel=${panelSeq}`);
  await new Promise(r => setTimeout(r, 20));

  // Enable monitoring on Tab 1 (kissanime.com.cy) -> 0 candidates
  await dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 30));
  assert.equal(dom.byId.get("siteName").textContent, "https://kissanime.com.cy");
  assert.equal(dom.byId.get("statusPill").textContent, "MONITORING");
  assert.equal(dom.byId.get("candidateCount").textContent, "0");

  // Switch active tab to Tab 2 (demo page) -> must immediately show 127.0.0.1:4173 IDLE, NOT kissanime.com.cy
  activeTabId = 2;
  await panelMod.refresh();
  assert.equal(dom.byId.get("siteName").textContent, "http://127.0.0.1:4173");
  assert.equal(dom.byId.get("statusPill").textContent, "IDLE");

  // Enable monitoring on Tab 2 -> scanner finds localStorage.access_token and updates candidateCount to "1"
  await dom.byId.get("enableBtn").click();
  await new Promise(r => setTimeout(r, 40));
  assert.equal(dom.byId.get("siteName").textContent, "http://127.0.0.1:4173");
  assert.equal(dom.byId.get("statusPill").textContent, "MONITORING");
  assert.equal(dom.byId.get("candidateCount").textContent, "1");
});


