import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {
  MAX_CANDIDATES_PER_REQUEST,
  MAX_JSON_DEPTH,
  MAX_RAW_BODY_BYTES,
  MAX_VALUE_LENGTH,
  MAX_VARIANTS_PER_VALUE,
  buildExposureAlert,
  classifyCredentialCandidate,
  extractRequestCandidates,
  fingerprintVariants,
  hmacFingerprint,
  importHmacKey,
  isUnapprovedDestination,
  normalizeExactOrigin,
  safeSourceLabel,
  valueVariants
} from "../lib/core.js";

const token = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";
const keyBytes = new Uint8Array(32).fill(7);
const key = await importHmacKey(keyBytes);

test("candidate classifier recognizes auth-named values", () => {
  assert.equal(classifyCredentialCandidate("some-long-value-123456", "access_token").kind, "auth_named");
});

test("candidate classifier ignores ordinary low-entropy values", () => {
  assert.equal(classifyCredentialCandidate("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "theme"), null);
  assert.equal(classifyCredentialCandidate("light", "theme"), null);
});

test("variant generation is bounded and includes URL encoding", () => {
  const variants = valueVariants(token);
  assert.ok(variants.includes(token));
  assert.ok(variants.includes(encodeURIComponent(token)));
  assert.ok(variants.length <= 8);
  const b64 = Buffer.from(token, "utf8").toString("base64");
  assert.ok(valueVariants(b64).includes(token));
});

test("HMAC fingerprint changes when the key changes", async () => {
  const first = await fingerprintVariants(key, token);
  const secondKey = await importHmacKey(new Uint8Array(32).fill(8));
  const second = await fingerprintVariants(secondKey, token);
  assert.notDeepEqual(first, second);
});

test("URL-encoded and Base64 outbound representations match the source credential fingerprint set", async () => {
  const source = new Set(await fingerprintVariants(key, token));
  for (const representation of [encodeURIComponent(token), Buffer.from(token, "utf8").toString("base64")]) {
    const outbound = await fingerprintVariants(key, representation);
    assert.ok(outbound.some(hash => source.has(hash)));
  }
});

test("request parser extracts nested JSON field values", () => {
  const body = new TextEncoder().encode(JSON.stringify({ event: "demo", nested: { session: token } }));
  const found = extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { raw: [{ bytes: body.buffer }] } });
  assert.ok(found.some(item => item.value === token && item.keyName === "session"));
});

test("request parser extracts query and form values", () => {
  const query = extractRequestCandidates({ url: `https://collector.invalid/collect?token=${encodeURIComponent(token)}` });
  assert.ok(query.some(item => item.value === token));
  const form = extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { formData: { auth_token: [token] } } });
  assert.ok(form.some(item => item.value === token && item.keyName === "auth_token"));
});

test("same-origin and approved destinations are trusted, unknown external origins are not", () => {
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://app.invalid", []), false);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://idp.invalid", ["https://idp.invalid"]), false);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://unknown.invalid", []), true);
});

test("alert contains sanitized evidence only, never the credential or fingerprint", () => {
  const alert = buildExposureAlert({
    source: { sourceOrigin: "https://app.invalid", sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named" },
    destinationOrigin: "https://collector.invalid",
    method: "POST",
    requestId: "req-123"
  });
  const serialized = JSON.stringify(alert);
  assert.equal(serialized.includes(token), false);
  assert.doesNotMatch(serialized, /[a-f0-9]{64}/);
  assert.equal(alert.severity, "high");
  assert.equal(alert.credentialValueStored, false);
  assert.equal(alert.credentialValueTransmitted, false);
});

// --- Phase 2: Candidate recognition, canonicalization, HMAC & vault tests ---

test("candidate classifier distinguishes auth_named, jwt_shaped, and high_entropy_candidate with confidence", () => {
  const authNamed = classifyCredentialCandidate("some-long-value-123456", "refresh_token");
  assert.deepEqual(authNamed, { kind: "auth_named", confidence: "high" });

  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.dGVzdC1zaWduYXR1cmU";
  const jwt = classifyCredentialCandidate(fakeJwt, "user_profile_blob");
  assert.deepEqual(jwt, { kind: "jwt_shaped", confidence: "high" });

  const opaque = classifyCredentialCandidate("k8X2mP9qR4vT7wZ1yB5nC3jL6hF0dG8sA4eQ", "widget_state");
  assert.deepEqual(opaque, { kind: "high_entropy_candidate", confidence: "medium" });
});

test("candidate classifier rejects short, oversized, malformed, and benign analytics values", () => {
  assert.equal(classifyCredentialCandidate("short123", "access_token"), null);
  assert.equal(classifyCredentialCandidate("a".repeat(MAX_VALUE_LENGTH + 1), "access_token"), null);
  assert.equal(classifyCredentialCandidate("GA1.2.123456789.1700000000", "_ga"), null);
  assert.equal(classifyCredentialCandidate("session-theme-dark-mode", "ui_preference"), null);
  assert.equal(classifyCredentialCandidate(null, "access_token"), null);
  assert.equal(classifyCredentialCandidate(123456789012345, "access_token"), null);
  assert.equal(classifyCredentialCandidate({ token: "abc" }, "access_token"), null);
});

test("canonicalization handles URL, Base64, Base64URL, malformed encodings, bounds, and rejects substrings", () => {
  const b64url = Buffer.from(token, "utf8").toString("base64url");
  assert.ok(valueVariants(b64url).includes(token));
  assert.ok(valueVariants(encodeURIComponent(token)).includes(token));

  // Malformed encodings fail safely without throwing
  assert.ok(Array.isArray(valueVariants("%E0%A4%A_broken_url_1234")));
  assert.ok(Array.isArray(valueVariants("!!!not-valid-base64-string-123456!!!")));

  // Max length boundary vs oversized
  const maxVal = "A".repeat(MAX_VALUE_LENGTH);
  assert.ok(valueVariants(maxVal).length >= 1);
  assert.ok(valueVariants(maxVal).length <= MAX_VARIANTS_PER_VALUE);
  assert.deepEqual(valueVariants("A".repeat(MAX_VALUE_LENGTH + 1)), []);

  // No 16-byte sliding windows / partial substring matching
  const variants = valueVariants(token);
  const partial16 = token.slice(0, 16);
  assert.equal(variants.includes(partial16), false);
});

test("HMAC-SHA-256 outputs 64-hex, is deterministic, keyed (not plain SHA-256), and key-sensitive", async () => {
  const h1 = await hmacFingerprint(key, token);
  const h2 = await hmacFingerprint(key, token);
  assert.equal(h1, h2);
  assert.match(h1, /^[a-f0-9]{64}$/);

  const otherTokenHash = await hmacFingerprint(key, `${token}-other`);
  assert.notEqual(h1, otherTokenHash);

  const plainShaDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const plainShaHex = [...new Uint8Array(plainShaDigest)].map(b => b.toString(16).padStart(2, "0")).join("");
  assert.notEqual(h1, plainShaHex);
});

function makeMemoryStorage(initial = {}) {
  const data = new Map(Object.entries(initial));
  return {
    get length() { return data.size; },
    key: i => [...data.keys()][i] ?? null,
    getItem: k => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => data.set(k, String(v)),
    removeItem: k => data.delete(k),
    clear: () => data.clear()
  };
}

async function runScannerInSandbox({ protocol = "https:", origin = "https://app.example", localStorageInit = {}, sessionStorageInit = {}, cookieStr = "", sendMessageHandler, topWindow = true }) {
  const source = await fs.readFile(new URL("../content/scanner.js", import.meta.url), "utf8");
  const messageListeners = [];
  const windowListeners = new Map();
  const docListeners = new Map();
  const localStorage = makeMemoryStorage(localStorageInit);
  const sessionStorage = makeMemoryStorage(sessionStorageInit);
  const globalObj = {
    location: { protocol, origin },
    localStorage,
    sessionStorage,
    document: {
      cookie: cookieStr,
      hidden: false,
      addEventListener: (e, fn) => docListeners.set(e, fn)
    },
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
    addEventListener: (e, fn) => windowListeners.set(e, fn),
    chrome: {
      runtime: {
        sendMessage: sendMessageHandler,
        onMessage: { addListener: fn => messageListeners.push(fn) }
      }
    }
  };
  globalObj.window = topWindow ? globalObj : { ...globalObj };
  globalObj.top = globalObj;
  globalObj.window.top = topWindow ? globalObj : {};
  globalObj.window.localStorage = localStorage;
  globalObj.window.sessionStorage = sessionStorage;
  globalObj.window.addEventListener = (e, fn) => windowListeners.set(e, fn);
  globalObj.globalThis = globalObj;

  vm.runInNewContext(source, globalObj);
  await new Promise(r => setTimeout(r, 25));
  return { globalObj, localStorage, sessionStorage, messageListeners, updateCookie: c => { globalObj.document.cookie = c; } };
}

test("scanner.js scans localStorage, sessionStorage, document.cookie, matches lib/core.js parity, and never sends raw values", async () => {
  const keyB64 = Buffer.from(keyBytes).toString("base64");
  const sentPayloads = [];
  const lsToken = "tt-demo-ls-access-token-123456";
  const ssJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzcy11c2VyIn0.dGVzdC1zaWduYXR1cmUtMTIz";
  const cookieToken = "k8X2mP9qR4vT7wZ1yB5nC3jL6hF0dG8sA4eQ";

  const sandbox = await runScannerInSandbox({
    localStorageInit: { access_token: `  ${lsToken}  `, theme: "dark" },
    sessionStorageInit: { profile_blob: ssJwt },
    cookieStr: `opaque_sid=${cookieToken}; pref=compact`,
    sendMessageHandler: async msg => {
      sentPayloads.push(msg);
      if (msg.type === "TT_GET_HMAC_KEY") return { ok: true, key: keyB64 };
      if (msg.type === "TT_REGISTER_FINGERPRINTS") return { ok: true, accepted: msg.candidates.length };
      return { ok: false };
    }
  });

  const regMsg = sentPayloads.find(m => m.type === "TT_REGISTER_FINGERPRINTS");
  assert.ok(regMsg);
  assert.equal(regMsg.sourceOrigin, "https://app.example");
  assert.equal(regMsg.candidates.length, 3);

  // Verify zero raw candidate values or key names leak into runtime messages
  const serialized = JSON.stringify(sentPayloads);
  for (const secret of [lsToken, ssJwt, cookieToken, "opaque_sid"]) {
    assert.equal(serialized.includes(secret), false);
  }

  // Verify exact parity with lib/core.js fingerprintVariants & safeSourceLabel
  const expectedLsHashes = await fingerprintVariants(key, lsToken);
  const lsEntry = regMsg.candidates.find(c => c.sourceType === "localStorage");
  assert.equal(lsEntry.sourceLabel, safeSourceLabel("access_token", "auth_named"));
  assert.deepEqual([...lsEntry.fingerprints], [...expectedLsHashes]);

  const ssEntry = regMsg.candidates.find(c => c.sourceType === "sessionStorage");
  assert.equal(ssEntry.candidateKind, "jwt_shaped");
  assert.deepEqual([...ssEntry.fingerprints], [...(await fingerprintVariants(key, ssJwt))]);

  const cookieEntry = regMsg.candidates.find(c => c.sourceType === "cookie");
  assert.equal(cookieEntry.candidateKind, "high_entropy_candidate");
  assert.deepEqual([...cookieEntry.fingerprints], [...(await fingerprintVariants(key, cookieToken))]);

  // Logout clears storage -> rescan registers empty candidates so old fingerprints are replaced
  sandbox.localStorage.clear();
  sandbox.sessionStorage.clear();
  sandbox.updateCookie("");
  for (const fn of sandbox.messageListeners) fn({ type: "TOKEN_TRACE_RESCAN" });
  await new Promise(r => setTimeout(r, 25));

  const regMsgs = sentPayloads.filter(m => m.type === "TT_REGISTER_FINGERPRINTS");
  assert.equal(regMsgs.length, 2);
  assert.deepEqual([...regMsgs[1].candidates], []);
});

test("scanner.js retries registration after failure and ignores unsupported non-HTTP(S) pages", async () => {
  const keyB64 = Buffer.from(keyBytes).toString("base64");
  let failNextReg = true;
  let regAttempts = 0;

  const sandbox = await runScannerInSandbox({
    localStorageInit: { access_token: token },
    sendMessageHandler: async msg => {
      if (msg.type === "TT_GET_HMAC_KEY") return { ok: true, key: keyB64 };
      if (msg.type === "TT_REGISTER_FINGERPRINTS") {
        regAttempts++;
        if (failNextReg) {
          failNextReg = false;
          return { ok: false, accepted: 0 };
        }
        return { ok: true, accepted: msg.candidates.length };
      }
      return { ok: false };
    }
  });

  // First attempt failed -> second scan without changing storage must NOT be suppressed by lastSignature
  assert.equal(regAttempts, 1);
  await sandbox.globalObj.__tokenTraceScannerState.scan();
  assert.equal(regAttempts, 2);

  // Stop clears signature so re-scan registers again
  for (const fn of sandbox.messageListeners) fn({ type: "TOKEN_TRACE_STOP" });
  for (const fn of sandbox.messageListeners) fn({ type: "TOKEN_TRACE_RESCAN" });
  await new Promise(r => setTimeout(r, 25));
  assert.equal(regAttempts, 3);

  // Unsupported page (about:blank) must not request HMAC key or register
  let unsupportedMessages = 0;
  await runScannerInSandbox({
    protocol: "about:",
    origin: "null",
    localStorageInit: { access_token: token },
    sendMessageHandler: async () => { unsupportedMessages++; return { ok: false }; }
  });
  assert.equal(unsupportedMessages, 0);
});

test("service-worker vault lifecycle: snapshot replacement, logout empty clear, malformed preservation, tab/origin isolation, and bounds", async () => {
  const sessionMap = new Map();
  const localMap = new Map();
  const listeners = { runtimeMessages: [], onInstalled: [] };
  let hasWebReqListener = false;
  const extId = "tt-phase2-test-id";

  globalThis.chrome = {
    storage: {
      session: {
        get: async keys => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (sessionMap.has(k)) out[k] = structuredClone(sessionMap.get(k));
          return out;
        },
        set: async items => { for (const [k, v] of Object.entries(items)) sessionMap.set(k, structuredClone(v)); },
        remove: async () => {},
        clear: async () => sessionMap.clear()
      },
      local: {
        get: async () => ({}),
        set: async items => { for (const [k, v] of Object.entries(items)) localMap.set(k, structuredClone(v)); },
        remove: async () => {}
      }
    },
    permissions: {
      contains: async () => true,
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get: async id => ({ id, url: id === 1 ? "https://a.example/app" : "https://b.example/app" }),
      sendMessage: async () => ({}),
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    scripting: { executeScript: async () => [] },
    sidePanel: { open: async () => {} },
    action: { onClicked: { addListener: () => {} } },
    webRequest: {
      onBeforeRequest: {
        hasListener: () => hasWebReqListener,
        addListener: () => { hasWebReqListener = true; },
        removeListener: () => { hasWebReqListener = false; }
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: fn => listeners.onInstalled.push(fn) },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: fn => listeners.runtimeMessages.push(fn) },
      sendMessage: async (message, sender) => {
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

  await import(`../background/service-worker.js?phase2=${Date.now()}`);
  for (const fn of listeners.onInstalled) await fn();
  const panelSender = { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
  const tab1Sender = { id: extId, tab: { id: 1 }, url: "https://a.example/app", frameId: 0 };

  await globalThis.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "https://a.example" }, panelSender);

  // Key is 32 random bytes stored in session only, never in local
  const keyResp = await globalThis.chrome.runtime.sendMessage({ type: "TT_GET_HMAC_KEY" }, tab1Sender);
  assert.equal(keyResp.ok, true);
  assert.equal(Buffer.from(keyResp.key, "base64").length, 32);
  assert.equal(localMap.has("tt_hmac_key_b64"), false);

  const hashA = "a".repeat(64);
  const hashB = "b".repeat(64);

  // Valid registration
  const r1 = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: [hashA] }]
  }, tab1Sender);
  assert.deepEqual(r1, { ok: true, accepted: 1 });

  // Malformed non-empty payload must fail and preserve hashA
  const rBad = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: ["not-64-hex"] }]
  }, tab1Sender);
  assert.equal(rBad.ok, false);
  assert.ok(sessionMap.get("tt_fingerprint_vault")["1"][hashA]);

  // Snapshot replacement replaces hashA with hashB
  const r2 = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: [{ sourceType: "sessionStorage", sourceLabel: "jwt", candidateKind: "jwt_shaped", fingerprints: [hashB] }]
  }, tab1Sender);
  assert.deepEqual(r2, { ok: true, accepted: 1 });
  assert.equal(sessionMap.get("tt_fingerprint_vault")["1"][hashA], undefined);
  assert.ok(sessionMap.get("tt_fingerprint_vault")["1"][hashB]);

  // Origin mismatch & subframe & unmonitored tab rejected
  const rOriginMismatch = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://evil.example",
    candidates: []
  }, tab1Sender);
  assert.equal(rOriginMismatch.ok, false);

  const rSubframe = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: []
  }, { ...tab1Sender, frameId: 3 });
  assert.equal(rSubframe, undefined);

  const rUnmonitored = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://b.example",
    candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: [hashA] }]
  }, { id: extId, tab: { id: 2 }, url: "https://b.example/app", frameId: 0 });
  assert.equal(rUnmonitored.ok, false);
  assert.equal(sessionMap.get("tt_fingerprint_vault")["2"], undefined);

  // Oversized candidate registration (>100 candidates, >8 hashes each) is bounded
  const oversized = Array.from({ length: 150 }, (_, i) => ({
    sourceType: "localStorage",
    sourceLabel: "access_token",
    candidateKind: "auth_named",
    fingerprints: Array.from({ length: 12 }, (_, j) => (i.toString(16).padStart(4, "0") + j.toString(16).padStart(2, "0")).padEnd(64, "0"))
  }));
  const rCap = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: oversized
  }, tab1Sender);
  assert.equal(rCap.ok, true);
  assert.equal(rCap.accepted, 800);

  // Empty scan after logout clears vault
  const rEmpty = await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: []
  }, tab1Sender);
  assert.deepEqual(rEmpty, { ok: true, accepted: 0 });
  assert.deepEqual(sessionMap.get("tt_fingerprint_vault")["1"], {});

  // Extension reload (onInstalled) clears old session vault and rotates session key
  await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "https://a.example",
    candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: [hashA] }]
  }, tab1Sender);
  for (const fn of listeners.onInstalled) await fn();
  assert.equal(sessionMap.get("tt_fingerprint_vault"), undefined);
  assert.notEqual(sessionMap.get("tt_hmac_key_b64"), keyResp.key);
});

// --- Phase 3: Outbound request inspection, attribution, trust & sanitization tests (Tests A-I) ---

test("Phase 3 Test A: URL query parameter extraction returns complete candidate without unrelated URL text", () => {
  const found = extractRequestCandidates({
    url: `https://collector.invalid/v1/events/ping?type=metric&token=${encodeURIComponent(token)}&ok=1`
  });
  assert.deepEqual(
    found,
    [
      { value: "metric", keyName: "type" },
      { value: token, keyName: "token" },
      { value: "1", keyName: "ok" }
    ]
  );
  assert.equal(found.some(item => item.value.includes("collector.invalid") || item.value.includes("events") || item.value.includes("ping")), false);
});

test("Phase 3 Test B: JSON POST body extracts nested value and enforces depth/candidate limits", () => {
  const rawBytes = new TextEncoder().encode(JSON.stringify({ event: "demo", nested: { session: token } }));
  const found = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: rawBytes.buffer }] }
  });
  assert.ok(found.some(item => item.value === token && item.keyName === "session"));

  // Typed-array slice with non-zero byteOffset must read only the slice, not surrounding buffer bytes
  const padded = new Uint8Array(rawBytes.length + 16).fill(0x78); // 'x'
  padded.set(rawBytes, 8);
  const view = new Uint8Array(padded.buffer, 8, rawBytes.length);
  const fromView = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: view }] }
  });
  assert.ok(fromView.some(item => item.value === token && item.keyName === "session"));

  // Depth limit (> MAX_JSON_DEPTH) stops deep extraction
  let deepObj = { session: token };
  for (let i = 0; i < MAX_JSON_DEPTH + 2; i++) deepObj = { nest: deepObj };
  const deepBytes = new TextEncoder().encode(JSON.stringify(deepObj));
  const deepFound = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: deepBytes.buffer }] }
  });
  assert.equal(deepFound.some(item => item.value === token), false);

  // Candidate count limit
  const manyObj = Object.fromEntries(Array.from({ length: MAX_CANDIDATES_PER_REQUEST + 20 }, (_, i) => [`k${i}`, `v${i}`]));
  const manyBytes = new TextEncoder().encode(JSON.stringify(manyObj));
  const manyFound = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: manyBytes.buffer }] }
  });
  assert.equal(manyFound.length, MAX_CANDIDATES_PER_REQUEST);
});

test("Phase 3 Test C: application/x-www-form-urlencoded POST supports formData and raw text without double-decoding", () => {
  const formRes = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { formData: { event: ["demo"], token: [token] } }
  });
  assert.ok(formRes.some(item => item.keyName === "token" && item.value === token));

  const rawForm = new TextEncoder().encode(`event=demo&token=${encodeURIComponent(token)}`);
  const rawRes = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: rawForm.buffer }] }
  });
  assert.ok(rawRes.some(item => item.keyName === "token" && item.value === token));

  // Plain-text body only extracted when entire trimmed body is one complete token-like candidate
  const plainToken = new TextEncoder().encode(`  ${token}  `);
  const plainRes = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: plainToken.buffer }] }
  });
  assert.deepEqual(plainRes, [{ value: token, keyName: "unlabelled_body_value" }]);

  // Arbitrary prose containing a JWT substring must NOT be scanned for substrings
  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIz";
  const prose = new TextEncoder().encode(`ordinary text containing ${fakeJwt} inside prose`);
  assert.deepEqual(
    extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { raw: [{ bytes: prose.buffer }] } }),
    []
  );
});

test("Phase 3 Test D: oversized raw body (100 KiB + 1 byte) with token near beginning skips entire raw body", () => {
  const payload = new Uint8Array(MAX_RAW_BODY_BYTES + 1);
  payload.fill(0x61); // 'a'
  const jsonPrefix = new TextEncoder().encode(`{"session":${JSON.stringify(token)},"pad":"`);
  payload.set(jsonPrefix, 0);
  payload.set(new TextEncoder().encode('"}'), payload.length - 2);

  const found = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: payload.buffer }] }
  });
  assert.deepEqual(found, []);

  // Also test multi-chunk oversized body where chunk 1 is under limit and chunk 2 pushes total over 100 KiB
  const chunk1 = new TextEncoder().encode(JSON.stringify({ session: token, note: "x".repeat(60 * 1024) }));
  const chunk2 = new Uint8Array(41 * 1024).fill(0x20);
  assert.ok(chunk1.byteLength + chunk2.byteLength > MAX_RAW_BODY_BYTES);
  const multiChunkFound = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: chunk1.buffer }, { bytes: chunk2.buffer }] }
  });
  assert.deepEqual(multiChunkFound, []);
});

test("Phase 3 Test E: binary payload with invalid UTF-8 or control bytes skips entire raw body safely", () => {
  const tokenBytes = new TextEncoder().encode(token);
  const invalidUtf8 = new Uint8Array(tokenBytes.length + 10);
  invalidUtf8.set(tokenBytes, 0);
  invalidUtf8.set([0xff, 0xfe, 0x80, 0x00, 0x01], tokenBytes.length);

  assert.deepEqual(
    extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { raw: [{ bytes: invalidUtf8.buffer }] } }),
    []
  );

  // Valid UTF-8 containing binary control character \x01
  const ctrl = new TextEncoder().encode(`{"session":${JSON.stringify(token)},"b":"\u0001"}`);
  assert.deepEqual(
    extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { raw: [{ bytes: ctrl.buffer }] } }),
    []
  );

  // File upload placeholder & requestBody.error are skipped safely
  assert.deepEqual(
    extractRequestCandidates({ url: "https://collector.invalid/collect", requestBody: { raw: [{ file: "/tmp/secret.bin" }] } }),
    []
  );
  assert.deepEqual(
    extractRequestCandidates({
      url: "https://collector.invalid/collect",
      requestBody: { error: "Unknown error.", raw: [{ bytes: new TextEncoder().encode(`{"session":${JSON.stringify(token)}}`).buffer }] }
    }),
    []
  );
});

test("Phase 3 Test F: malformed JSON fails safely without exception or partial extraction", () => {
  const broken = new TextEncoder().encode(`{"event":"demo","session":${JSON.stringify(token)}`);
  const found = extractRequestCandidates({
    url: "https://collector.invalid/collect",
    requestBody: { raw: [{ bytes: broken.buffer }] }
  });
  assert.deepEqual(found, []);
});

test("Phase 3 Test G: exact and canonicalized representations match; substring and similar values do not", async () => {
  const sourceHashes = new Set(await fingerprintVariants(key, token));

  const exactHashes = await fingerprintVariants(key, token);
  const urlEncHashes = await fingerprintVariants(key, encodeURIComponent(token));
  const b64Hashes = await fingerprintVariants(key, Buffer.from(token, "utf8").toString("base64"));
  assert.ok(exactHashes.some(h => sourceHashes.has(h)));
  assert.ok(urlEncHashes.some(h => sourceHashes.has(h)));
  assert.ok(b64Hashes.some(h => sourceHashes.has(h)));

  const wrappingSubstring = await fingerprintVariants(key, `prefix-${token}-suffix`);
  const partialPrefix = await fingerprintVariants(key, token.slice(0, 16));
  const similarDifferent = await fingerprintVariants(key, `${token.slice(0, -1)}Z`);
  assert.equal(wrappingSubstring.some(h => sourceHashes.has(h)), false);
  assert.equal(partialPrefix.some(h => sourceHashes.has(h)), false);
  assert.equal(similarDifferent.some(h => sourceHashes.has(h)), false);
});

test("Phase 3 Test H: exact-origin trust evaluation rejects scheme, port, wildcard, and path/query inputs", () => {
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://app.invalid", []), false);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://idp.invalid", ["https://idp.invalid"]), false);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://unknown.invalid", ["https://idp.invalid"]), true);

  // Scheme, port, and subdomain mismatches are NOT trusted
  assert.equal(isUnapprovedDestination("https://app.invalid", "http://app.invalid", []), true);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://app.invalid:8443", []), true);
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://sub.idp.invalid", ["https://idp.invalid"]), true);

  // Path, query, or fragment strings cannot be normalized/stored as approved origins
  assert.equal(normalizeExactOrigin("https://idp.invalid/callback?x=1"), null);
  assert.equal(normalizeExactOrigin("https://idp.invalid/#frag"), null);
  assert.equal(normalizeExactOrigin("https://idp.invalid/"), null);
  assert.equal(normalizeExactOrigin("https://idp.invalid:8443"), "https://idp.invalid:8443");
  assert.equal(isUnapprovedDestination("https://app.invalid", "https://idp.invalid", ["https://idp.invalid/callback?x=1"]), true);
});

test("Phase 3 Test I & SW request pipeline: top-frame attribution, exact origin matching, deduplication, and sanitized alerts", async () => {
  const sessionMap = new Map();
  const localMap = new Map();
  const listeners = { runtimeMessages: [], onBeforeRequest: [] };
  const extId = "tt-phase3-test-id";

  globalThis.chrome = {
    storage: {
      session: {
        get: async keys => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) if (sessionMap.has(k)) out[k] = structuredClone(sessionMap.get(k));
          return out;
        },
        set: async items => { for (const [k, v] of Object.entries(items)) sessionMap.set(k, structuredClone(v)); },
        remove: async () => {},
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
        remove: async () => {}
      }
    },
    permissions: {
      contains: async () => true,
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get: async id => ({ id, url: "http://127.0.0.1:4173/index.html" }),
      sendMessage: async () => ({}),
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    scripting: { executeScript: async () => [] },
    sidePanel: { open: async () => {} },
    action: { onClicked: { addListener: () => {} } },
    webRequest: {
      onBeforeRequest: {
        hasListener: fn => listeners.onBeforeRequest.includes(fn),
        addListener: fn => { if (!listeners.onBeforeRequest.includes(fn)) listeners.onBeforeRequest.push(fn); },
        removeListener: fn => {
          const idx = listeners.onBeforeRequest.indexOf(fn);
          if (idx !== -1) listeners.onBeforeRequest.splice(idx, 1);
        }
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: fn => listeners.runtimeMessages.push(fn) },
      sendMessage: async (message, sender) => {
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

  await import(`../background/service-worker.js?phase3=${Date.now()}`);
  const panelSender = { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };
  const tabSender = { id: extId, tab: { id: 1 }, url: "http://127.0.0.1:4173/index.html", frameId: 0 };

  await globalThis.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: 1, origin: "http://127.0.0.1:4173" }, panelSender);
  const keyResp = await globalThis.chrome.runtime.sendMessage({ type: "TT_GET_HMAC_KEY" }, tabSender);
  const swKey = await importHmacKey(Uint8Array.from(atob(keyResp.key), c => c.charCodeAt(0)));
  const tokenHashes = await fingerprintVariants(swKey, token);

  await globalThis.chrome.runtime.sendMessage({
    type: "TT_REGISTER_FINGERPRINTS",
    sourceOrigin: "http://127.0.0.1:4173",
    candidates: [{ sourceType: "localStorage", sourceLabel: "access_token", candidateKind: "auth_named", fingerprints: tokenHashes }]
  }, tabSender);

  // Path/query string cannot be stored via TT_TRUST_DESTINATION
  const badTrust = await globalThis.chrome.runtime.sendMessage({
    type: "TT_TRUST_DESTINATION",
    sourceOrigin: "http://127.0.0.1:4173",
    destinationOrigin: "http://127.0.0.1:4174/collect?a=1"
  }, panelSender);
  assert.equal(badTrust.ok, false);

  // Subframe (frameId !== 0), cross-origin initiator, and missing attribution are skipped
  for (const fn of listeners.onBeforeRequest) {
    await fn({ tabId: 1, frameId: 2, initiator: "http://127.0.0.1:4173", method: "GET", requestId: "req-iframe", url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(token)}` });
    await fn({ tabId: 1, frameId: 0, initiator: "https://widget.invalid", method: "GET", requestId: "req-other-init", url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(token)}` });
    await fn({ tabId: 1, frameId: 0, method: "GET", requestId: "req-no-attr", url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(token)}` });
  }
  await new Promise(r => setTimeout(r, 25));
  assert.equal((localMap.get("tt_alerts") || []).length, 0);

  // Top-level monitored request triggers one sanitized alert; duplicate requestId is deduplicated
  const validReq = {
    tabId: 1,
    frameId: 0,
    initiator: "http://127.0.0.1:4173",
    method: "POST",
    requestId: "req-leak-1",
    url: `http://127.0.0.1:4174/collect?token=${encodeURIComponent(token)}`,
    requestBody: { raw: [{ bytes: new TextEncoder().encode(JSON.stringify({ session: token })).buffer }] }
  };
  for (const fn of listeners.onBeforeRequest) {
    await fn(validReq);
    await fn(validReq);
  }
  await new Promise(r => setTimeout(r, 30));

  const alerts = localMap.get("tt_alerts") || [];
  assert.equal(alerts.length, 1);
  const serializedAlert = JSON.stringify(alerts[0]);
  assert.equal(serializedAlert.includes(token), false);
  assert.equal(serializedAlert.includes(encodeURIComponent(token)), false);
  assert.equal(serializedAlert.includes("/collect"), false);
  assert.doesNotMatch(serializedAlert, /[a-f0-9]{64}/);
  assert.equal(alerts[0].sourceOrigin, "http://127.0.0.1:4173");
  assert.equal(alerts[0].destinationOrigin, "http://127.0.0.1:4174");
  assert.equal(alerts[0].matchType, "exact_hmac_fingerprint");

  // Trusting exact destination origin suppresses future alerts for that source->destination pair
  const okTrust = await globalThis.chrome.runtime.sendMessage({
    type: "TT_TRUST_DESTINATION",
    sourceOrigin: "http://127.0.0.1:4173",
    destinationOrigin: "http://127.0.0.1:4174"
  }, panelSender);
  assert.equal(okTrust.ok, true);

  for (const fn of listeners.onBeforeRequest) {
    await fn({ ...validReq, requestId: "req-leak-2" });
  }
  await new Promise(r => setTimeout(r, 25));
  assert.equal((localMap.get("tt_alerts") || []).length, 1);
});
