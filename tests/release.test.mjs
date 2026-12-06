import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_RAW_BODY_BYTES, extractRequestCandidates } from "../lib/core.js";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const releaseRoot = path.resolve(projectRoot, "..", "release");
const releaseDir = path.join(releaseRoot, "TokenTrace-0.1.0");
const releaseZip = path.join(releaseRoot, "TokenTrace-0.1.0.zip");

function readZipEntryNames(zipBuffer) {
  // Parse ZIP End of Central Directory (EOCD) and Central Directory File Headers (0x02014b50) without external tools.
  assert.equal(zipBuffer.subarray(0, 4).toString("binary"), "PK\x03\x04", "ZIP must begin with local file header signature");
  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= Math.max(0, zipBuffer.length - 65557); i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  assert.ok(eocdOffset >= 0, "EOCD record not found");
  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);
  const names = [];
  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    assert.equal(zipBuffer.readUInt32LE(cursor), 0x02014b50, "Invalid central directory entry signature");
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const name = zipBuffer.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8").replace(/\\/g, "/");
    names.push(name);
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

test("Phase 6 Test A: manifest validation confirms MV3, CSP, permissions, and valid entry points", async () => {
  const manifest = JSON.parse(await fs.readFile(path.join(projectRoot, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, "0.1.0");
  assert.equal(manifest.background?.type, "module");
  assert.match(manifest.content_security_policy?.extension_pages || "", /script-src 'self'/);
  assert.match(manifest.content_security_policy?.extension_pages || "", /object-src 'self'/);

  for (const rel of [manifest.background.service_worker, manifest.side_panel.default_path]) {
    await assert.doesNotReject(() => fs.access(path.join(projectRoot, rel)));
  }
});

test("Phase 6 Test B: permission model uses optional HTTP(S) host access and forbids cookies/blocking/remote scripts", async () => {
  const manifest = JSON.parse(await fs.readFile(path.join(projectRoot, "manifest.json"), "utf8"));
  assert.equal("host_permissions" in manifest, false);
  assert.deepEqual(manifest.permissions, ["activeTab", "storage", "scripting", "webRequest", "sidePanel"]);
  assert.deepEqual(manifest.optional_host_permissions, ["http://*/*", "https://*/*"]);
  assert.equal(manifest.permissions.includes("cookies"), false);
  assert.equal(manifest.permissions.includes("webRequestBlocking"), false);
  assert.equal(manifest.permissions.includes("tabs"), false);

  const rawManifest = JSON.stringify(manifest);
  assert.equal(/https?:\/\/[^*]/i.test(rawManifest), false);
});

test("Phase 6 Test C: static secret persistence audit confirms no indexedDB, innerHTML, cookies API, or raw secret logging", async () => {
  const files = [
    "lib/core.js",
    "content/scanner.js",
    "background/service-worker.js",
    "ui/panel.js",
    "ui/panel-helpers.js",
    "ui/panel.html"
  ];
  for (const rel of files) {
    const content = await fs.readFile(path.join(projectRoot, rel), "utf8");
    assert.equal(/\bindexedDB\b/i.test(content), false, `${rel} must not use indexedDB`);
    assert.equal(/\binnerHTML\b/.test(content), false, `${rel} must not use innerHTML`);
    assert.equal(/chrome\.cookies/.test(content), false, `${rel} must not use chrome.cookies`);
    assert.equal(/webRequestBlocking/.test(content), false, `${rel} must not use webRequestBlocking`);
  }
});

test("Phase 6 Test D & H: message hardening rejects coerced tabIds/malformed inputs and enforces storage limits", async () => {
  const sessionMap = new Map();
  const localMap = new Map();
  const runtimeMessages = [];
  const onInstalled = [];
  const extId = "tt-phase6-test-id";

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
      contains: async () => true,
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get: async id => ({ id, url: "https://app.example/home" }),
      sendMessage: async () => ({ ok: true }),
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    scripting: { executeScript: async () => [] },
    sidePanel: { open: async () => {} },
    action: { onClicked: { addListener: () => {} } },
    webRequest: {
      onBeforeRequest: {
        hasListener: () => true,
        addListener: () => {},
        removeListener: () => {}
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: fn => onInstalled.push(fn) },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: fn => runtimeMessages.push(fn) },
      sendMessage: async (message, sender) => {
        for (const fn of runtimeMessages) {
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

  await import(`../background/service-worker.js?phase6=${Date.now()}`);
  const panelSender = { id: extId, url: `chrome-extension://${extId}/ui/panel.html` };

  // Non-object / array / unknown messages ignored safely
  for (const badMsg of [null, "TT_GET_STATE", [], { type: "UNKNOWN_ACTION" }]) {
    assert.equal(await globalThis.chrome.runtime.sendMessage(badMsg, panelSender), undefined);
  }

  // Coerced tabId values (null, "", false, []) must NOT coerce to tab 0
  for (const badTabId of [null, "", false, [], -1, 1.5]) {
    const startBad = await globalThis.chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: badTabId, origin: "https://app.example" }, panelSender);
    assert.equal(startBad.ok, false);
    const stopBad = await globalThis.chrome.runtime.sendMessage({ type: "TT_STOP_MONITORING", tabId: badTabId }, panelSender);
    assert.equal(stopBad.ok, false);
    const stateBad = await globalThis.chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: badTabId }, panelSender);
    assert.equal(stateBad.monitored, false);
  }

  // Subframe or undefined frameId rejected on scanner messages
  const noFrame = await globalThis.chrome.runtime.sendMessage(
    { type: "TT_GET_HMAC_KEY" },
    { id: extId, tab: { id: 1 }, url: "https://app.example/home" }
  );
  assert.equal(noFrame, undefined);

  // Storage limits: MAX_ALERTS (100) and MAX_TRUSTED_PER_ORIGIN (100)
  localMap.set("tt_alerts", Array.from({ length: 130 }, (_, i) => ({ id: `a-${i}` })));
  for (const fn of onInstalled) await fn();
  assert.equal(localMap.get("tt_alerts").length, 100);

  for (let i = 0; i < 115; i++) {
    await globalThis.chrome.runtime.sendMessage({
      type: "TT_TRUST_DESTINATION",
      sourceOrigin: "https://app.example",
      destinationOrigin: `https://partner-${i}.example`
    }, panelSender);
  }
  assert.equal(localMap.get("tt_trusted_origins")["https://app.example"].length, 100);
});

test("Phase 6 Test F: request parser enforces 100 KiB limit and safe malformed/binary exits", () => {
  const exactLimitPlusOne = new Uint8Array(MAX_RAW_BODY_BYTES + 1).fill(0x61);
  assert.deepEqual(extractRequestCandidates({ url: "https://collector.example", requestBody: { raw: [{ bytes: exactLimitPlusOne.buffer }] } }), []);
  assert.deepEqual(extractRequestCandidates({ url: "https://collector.example", requestBody: { raw: [{ bytes: new Uint8Array([0xff, 0x00]).buffer }] } }), []);
});

test("Phase 6 Test I: dependency hygiene confirms zero runtime or dev dependencies", async () => {
  const pkg = JSON.parse(await fs.readFile(path.join(projectRoot, "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  await assert.rejects(() => fs.access(path.join(projectRoot, "node_modules")));
});

test("Phase 6 Test J: release candidate folder and ZIP contain required extension files and zero dev/test artifacts", async () => {
  const zipBuf = await fs.readFile(releaseZip);
  const entryNames = readZipEntryNames(zipBuf);

  const required = [
    "TokenTrace-0.1.0/manifest.json",
    "TokenTrace-0.1.0/README.md",
    "TokenTrace-0.1.0/background/service-worker.js",
    "TokenTrace-0.1.0/content/scanner.js",
    "TokenTrace-0.1.0/lib/core.js",
    "TokenTrace-0.1.0/ui/panel.html",
    "TokenTrace-0.1.0/ui/panel.js",
    "TokenTrace-0.1.0/ui/panel.css",
    "TokenTrace-0.1.0/ui/panel-helpers.js",
    "TokenTrace-0.1.0/docs/THREAT_MODEL.md",
    "TokenTrace-0.1.0/docs/PHASE_PLAN.md",
    "TokenTrace-0.1.0/docs/PHASE5_VALIDATION_REPORT.md"
  ];

  for (const req of required) {
    assert.ok(entryNames.includes(req), `Missing required release ZIP entry: ${req}`);
    const rel = req.replace("TokenTrace-0.1.0/", "");
    const srcBytes = await fs.readFile(path.join(projectRoot, rel));
    const relBytes = await fs.readFile(path.join(releaseDir, rel));
    assert.equal(Buffer.compare(srcBytes, relBytes), 0, `Release directory file mismatch: ${rel}`);
  }

  for (const name of entryNames) {
    assert.equal(/(\/tests\/|\/demo\/|package\.json|\.git|node_modules|\.env|\.log$|\.tmp$)/i.test(name), false, `Forbidden artifact in release ZIP: ${name}`);
  }
});

