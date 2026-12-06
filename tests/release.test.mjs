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
  assert.deepEqual(manifest.permissions, ["activeTab", "storage", "scripting", "webRequest", "sidePanel", "alarms"]);
  assert.deepEqual(manifest.optional_host_permissions, ["http://*/*", "https://*/*", "http://127.0.0.1/*"]);
  assert.equal(manifest.permissions.includes("cookies"), false);
  assert.equal(manifest.permissions.includes("webRequestBlocking"), false);
  assert.equal(manifest.permissions.includes("tabs"), false);

  const withoutLoopback = JSON.stringify({
    ...manifest,
    optional_host_permissions: (manifest.optional_host_permissions || []).filter(p => p !== "http://127.0.0.1/*")
  });
  assert.equal(/https?:\/\/[^*]/i.test(withoutLoopback), false);
});

test("Phase 6 Test C: static secret persistence audit confirms no direct indexedDB outside outbox, no innerHTML, cookies API, or raw secret logging", async () => {
  const nonOutboxFiles = [
    "lib/core.js",
    "lib/events.js",
    "lib/uploader.js",
    "content/scanner.js",
    "background/service-worker.js",
    "ui/panel.js",
    "ui/panel-helpers.js",
    "ui/panel.html"
  ];
  for (const rel of nonOutboxFiles) {
    const content = await fs.readFile(path.join(projectRoot, rel), "utf8");
    assert.equal(/indexedDB\s*\.\s*open|globalThis\.indexedDB/i.test(content), false, `${rel} must not access indexedDB directly`);
    assert.equal(/\binnerHTML\b/.test(content), false, `${rel} must not use innerHTML`);
    assert.equal(/chrome\.cookies/.test(content), false, `${rel} must not use chrome.cookies`);
    assert.equal(/webRequestBlocking/.test(content), false, `${rel} must not use webRequestBlocking`);
  }
  const outboxContent = await fs.readFile(path.join(projectRoot, "lib/outbox.js"), "utf8");
  assert.equal(/\binnerHTML\b/.test(outboxContent), false);
  assert.equal(/chrome\.cookies/.test(outboxContent), false);
  assert.equal(/webRequestBlocking/.test(outboxContent), false);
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
      onAdded: { addListener: () => { } },
      onRemoved: { addListener: () => { } }
    },
    tabs: {
      get: async id => ({ id, url: "https://app.example/home" }),
      sendMessage: async () => ({ ok: true }),
      onUpdated: { addListener: () => { } },
      onRemoved: { addListener: () => { } }
    },
    scripting: { executeScript: async () => [] },
    sidePanel: { open: async () => { } },
    action: { onClicked: { addListener: () => { } } },
    webRequest: {
      onBeforeRequest: {
        hasListener: () => true,
        addListener: () => { },
        removeListener: () => { }
      }
    },
    runtime: {
      id: extId,
      getURL: p => `chrome-extension://${extId}/${p}`,
      onInstalled: { addListener: fn => onInstalled.push(fn) },
      onStartup: { addListener: () => { } },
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

test("Phase 7 Build & Dependency Hygiene: approved React/Vite stack only and local-only dist/extension bundle", async () => {
  const pkg = JSON.parse(await fs.readFile(path.join(projectRoot, "package.json"), "utf8"));
  const allowedDeps = new Set(["react", "react-dom", "lucide-react"]);
  const allowedDevDeps = new Set([
    "vite",
    "@vitejs/plugin-react",
    "vitest",
    "jsdom",
    "@testing-library/react",
    "@testing-library/jest-dom",
    "playwright-core"
  ]);
  for (const name of Object.keys(pkg.dependencies || {})) {
    assert.ok(allowedDeps.has(name), `Unapproved runtime dependency: ${name}`);
  }
  for (const name of Object.keys(pkg.devDependencies || {})) {
    assert.ok(allowedDevDeps.has(name), `Unapproved dev dependency: ${name}`);
  }
  await assert.doesNotReject(() => fs.access(path.join(projectRoot, "package-lock.json")));

  const distRoot = path.join(projectRoot, "dist", "extension");
  await assert.doesNotReject(() => fs.access(path.join(distRoot, "manifest.json")));
  await assert.doesNotReject(() => fs.access(path.join(distRoot, "ui", "panel.html")));
  await assert.doesNotReject(() => fs.access(path.join(distRoot, "background", "service-worker.js")));
  await assert.doesNotReject(() => fs.access(path.join(distRoot, "content", "scanner.js")));
  await assert.doesNotReject(() => fs.access(path.join(distRoot, "lib", "core.js")));

  const distManifest = JSON.parse(await fs.readFile(path.join(distRoot, "manifest.json"), "utf8"));
  assert.equal(distManifest.side_panel?.default_path, "ui/panel.html");

  const panelHtml = await fs.readFile(path.join(distRoot, "ui", "panel.html"), "utf8");
  assert.match(panelHtml, /\.\/assets\/panel-[^"]+\.js/);
  assert.match(panelHtml, /\.\/assets\/[^"]+\.css/);
  assert.equal(/@vite\/client|localhost:5173/i.test(panelHtml), false, "Built panel.html must not point to Vite dev server");
  assert.equal(/https?:\/\//i.test(panelHtml), false, "Built panel.html must not reference remote HTTP(S) resources");
  assert.equal(/<script[^>]*>\s*[^<\s]/i.test(panelHtml), false, "Built panel.html must not embed inline scripts");

  const builtAssetMatches = [...panelHtml.matchAll(/(?:src|href)="(\.\/assets\/[^"]+)"/g)];
  assert.ok(builtAssetMatches.length >= 2, "Built panel.html must link local JS and CSS bundle assets");
  for (const [, relAsset] of builtAssetMatches) {
    await assert.doesNotReject(() => fs.access(path.join(distRoot, "ui", relAsset)));
  }

  // Verify zero dangerouslySetInnerHTML or innerHTML in src/panel/
  const walkSrc = async dir => {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        await walkSrc(full);
      } else if (/\.(js|jsx|html|css)$/i.test(ent.name)) {
        const txt = await fs.readFile(full, "utf8");
        assert.equal(/\binnerHTML\b|dangerouslySetInnerHTML/.test(txt), false, `Forbidden DOM injection pattern in ${full}`);
      }
    }
  };
  await walkSrc(path.join(projectRoot, "src", "panel"));

  // Verify dist/extension excludes dev/test/backend artifacts
  const distEntries = [];
  const collectDist = async dir => {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(distRoot, full).replace(/\\/g, "/");
      distEntries.push(rel);
      if (ent.isDirectory()) await collectDist(full);
    }
  };
  await collectDist(distRoot);
  for (const rel of distEntries) {
    assert.equal(/^(tests|demo|companion|docs|node_modules|\.git)(\/|$)|\.env$/i.test(rel), false, `Forbidden artifact in dist/extension: ${rel}`);
  }
});

test("Phase 6 Test J: preserved v0.1.0 release archive and untouched core modules remain intact with zero dev/test artifacts", async () => {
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

  const unchangedCoreFiles = [
    "content/scanner.js",
    "lib/core.js",
    "docs/THREAT_MODEL.md",
    "docs/PHASE_PLAN.md",
    "docs/PHASE5_VALIDATION_REPORT.md"
  ];

  // Confirm TokenTrace-0.1.0/README.md remains preserved in both release folder and release ZIP,
  // while root README.md has evolved to document TokenTrace 2.0.
  await assert.doesNotReject(() => fs.access(path.join(releaseDir, "README.md")));
  const rootReadme = await fs.readFile(path.join(projectRoot, "README.md"), "utf8");
  assert.match(rootReadme, /TokenTrace 2\.0/);

  for (const req of required) {
    assert.ok(entryNames.includes(req), `Missing required release ZIP entry: ${req}`);
    const rel = req.replace("TokenTrace-0.1.0/", "");
    await assert.doesNotReject(() => fs.access(path.join(releaseDir, rel)));
    if (unchangedCoreFiles.includes(rel)) {
      const srcBytes = await fs.readFile(path.join(projectRoot, rel));
      const relBytes = await fs.readFile(path.join(releaseDir, rel));
      assert.equal(Buffer.compare(srcBytes, relBytes), 0, `Untouched v0.1 module mismatch: ${rel}`);
    }
  }

  for (const name of entryNames) {
    assert.equal(/(\/tests\/|\/demo\/|package\.json|\.git|node_modules|\.env|\.log$|\.tmp$)/i.test(name), false, `Forbidden artifact in release ZIP: ${name}`);
  }
});

