import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PYTHON_EXE = path.join(PROJECT_ROOT, "companion", ".venv", "Scripts", "python.exe");
const EXT_ID = "gabcndbhfmilmbcagljijajepehlbjlj";
const EXT_ORIGIN = `chrome-extension://${EXT_ID}`;

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(err => (err ? reject(err) : resolve(addr.port)));
    });
    srv.on("error", reject);
  });
}

function runPythonCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON_EXE, ["-m", "tokentrace.cli.main", ...args], {
      cwd: path.join(PROJECT_ROOT, "companion"),
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"]
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", d => { stdout += d.toString(); });
    child.stderr.on("data", d => { stderr += d.toString(); });
    child.on("close", code => resolve({ code, stdout, stderr }));
    child.on("error", reject);
  });
}

function startCompanionDaemon({ port, dataDir, extensionId = EXT_ID }) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      PYTHON_EXE,
      [
        "-m",
        "tokentrace.cli.main",
        "companion",
        "start",
        "--host",
        "127.0.0.1",
        "--port",
        String(port),
        "--extension-id",
        extensionId,
        "--data-dir",
        dataDir
      ],
      {
        cwd: path.join(PROJECT_ROOT, "companion"),
        env: { ...process.env, PYTHONUNBUFFERED: "1", GEMINI_API_KEY: "", GOOGLE_API_KEY: "" },
        stdio: ["ignore", "pipe", "pipe"]
      }
    );

    let out = "";
    let err = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill();
        reject(new Error(`Timed out waiting for companion startup. stdout=${out} stderr=${err}`));
      }
    }, 15000);

    const checkReady = async () => {
      const match = out.match(/One-time Pairing Code:\s*([A-Z0-9-]+)/);
      if (match && out.includes("Press Ctrl+C to stop.")) {
        for (let i = 0; i < 20; i++) {
          try {
            const res = await globalThis.fetch(`http://127.0.0.1:${port}/api/v1/health`);
            if (res.ok) {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve({ child, pairingCode: match[1] });
              }
              return;
            }
          } catch {}
          await new Promise(r => setTimeout(r, 100));
        }
      }
    };

    child.stdout.on("data", d => {
      out += d.toString();
      void checkReady();
    });
    child.stderr.on("data", d => {
      err += d.toString();
    });
    child.on("exit", code => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Companion exited early with code ${code}: ${err}`));
      }
    });
  });
}

function createPersistentChromeHarness({ sessionBacking, localBacking, grantedOrigins = ["http://*/*", "https://*/*", "http://127.0.0.1/*"] }) {
  const runtimeMessages = [];
  const granted = new Set(grantedOrigins);
  const makeStorage = map => ({
    get: async keys => {
      const list = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of list) if (map.has(k)) out[k] = structuredClone(map.get(k));
      return out;
    },
    set: async items => {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    remove: async keys => {
      for (const k of (Array.isArray(keys) ? keys : [keys])) map.delete(k);
    },
    clear: async () => map.clear()
  });

  globalThis.chrome = {
    storage: {
      session: makeStorage(sessionBacking),
      local: makeStorage(localBacking),
      onChanged: { addListener: () => {} }
    },
    permissions: {
      contains: async ({ origins = [] }) => origins.every(o => granted.has(o)),
      request: async ({ origins = [] }) => {
        for (const o of origins) granted.add(o);
        return true;
      },
      onAdded: { addListener: () => {} },
      onRemoved: { addListener: () => {} }
    },
    tabs: {
      get: async id => ({ id, url: "https://app.example/home" }),
      query: async () => [{ id: 1, url: "https://app.example/home" }],
      sendMessage: async () => ({ ok: true }),
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      onActivated: { addListener: () => {} }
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
    alarms: {
      create: () => {},
      clear: async () => true,
      onAlarm: { addListener: () => {} }
    },
    runtime: {
      id: EXT_ID,
      getURL: p => `${EXT_ORIGIN}/${p}`,
      onInstalled: { addListener: () => {} },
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

  const panelSender = { id: EXT_ID, url: `${EXT_ORIGIN}/ui/panel.html` };
  return {
    bootWorker: async tag => {
      runtimeMessages.length = 0;
      await import(`../background/service-worker.js?e2e=${tag}-${Date.now()}`);
      await new Promise(r => setTimeout(r, 30));
    },
    dispatch: msg => globalThis.chrome.runtime.sendMessage(msg, panelSender)
  };
}

test("Backend Connectivity E2E: real FastAPI companion, Alembic 0005 SQLite, MV3 service worker, SW restart, AI degraded, and offline recovery", async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), "tt-e2e-"));
  const origFetch = globalThis.fetch;
  const sessionBacking = new Map();
  const localBacking = new Map();
  let daemon = null;

  try {
    // 1) Upgrade fresh temp SQLite database to Alembic head 0005
    const up = await runPythonCli(["db", "upgrade", "--data-dir", tempRoot]);
    assert.equal(up.code, 0, up.stderr);
    const dbStat = await runPythonCli(["db", "status", "--data-dir", tempRoot]);
    assert.equal(dbStat.code, 0);
    const dbJson = JSON.parse(dbStat.stdout.trim());
    assert.equal(dbJson.upgraded, true);
    assert.deepEqual(dbJson.current_heads, ["0005_phase6_ai_analyses"]);

    // 2) Test A: Boot real FastAPI companion on loopback 127.0.0.1:<port>
    const port = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    daemon = await startCompanionDaemon({ port, dataDir: tempRoot });

    const healthRes = await origFetch(`${baseUrl}/api/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, "ok");
    assert.equal(health.database_ready, true);

    const capsRes = await origFetch(`${baseUrl}/api/v1/capabilities`);
    assert.equal(capsRes.status, 200);
    const caps = await capsRes.json();
    assert.equal(caps.features.browser_ingestion, true);

    // Inject Chrome MV3 automatic extension Origin header when service worker calls companion over loopback
    globalThis.fetch = (url, init = {}) => {
      const target = String(url);
      const headers = new Headers(init.headers || {});
      if (target.startsWith(baseUrl)) {
        headers.set("Origin", EXT_ORIGIN);
      }
      return origFetch(url, { ...init, headers });
    };

    const h = createPersistentChromeHarness({ sessionBacking, localBacking });
    await h.bootWorker("boot1");

    // Test B: Opt into Developer Mode and pair over real HTTP loopback
    await h.dispatch({ type: "TT_SET_DEVELOPER_MODE", enabled: true });
    const pairRes = await h.dispatch({
      type: "TT_PAIR_COMPANION",
      companionUrl: baseUrl,
      pairingCode: daemon.pairingCode
    });
    assert.equal(pairRes.ok, true, JSON.stringify(pairRes));
    assert.equal(pairRes.companion.connected, true);

    // Confirm bearer token lives strictly in session storage, never localStorage
    assert.ok(typeof sessionBacking.get("tt_companion_session")?.token === "string");
    assert.equal(JSON.stringify([...localBacking.entries()]).includes(sessionBacking.get("tt_companion_session").token), false);

    // Check CORS / Origin enforcement against mismatched Origin directly
    const badOriginRes = await origFetch(`${baseUrl}/api/v1/companion/status`, {
      method: "GET",
      headers: {
        Host: `127.0.0.1:${port}`,
        Origin: "chrome-extension://" + "b".repeat(32),
        "X-TokenTrace-Client": "tokentrace-extension/2.0.0",
        Authorization: `Bearer ${sessionBacking.get("tt_companion_session").token}`
      }
    });
    assert.equal(badOriginRes.status, 403);

    // Test C: SW restart recovery + real correlation, timeline & lab session calls
    await h.bootWorker("restart");
    const postRestartState = await h.dispatch({ type: "TT_GET_DEVELOPER_STATE" });
    assert.equal(postRestartState.ok, true);
    assert.equal(postRestartState.companion.connected, true);
    assert.equal(postRestartState.companion.status, "connected");

    const corrRes = await h.dispatch({ type: "TT_RUN_CORRELATION", timeWindowSeconds: 10 });
    assert.equal(corrRes.ok, true);
    assert.ok(corrRes.timeline);

    const labRes = await h.dispatch({ type: "TT_START_LAB_SESSION" });
    assert.equal(labRes.ok, true);
    assert.ok(labRes.lab?.lab_session?.lab_session_id);

    // Test D: Real Gemini status + saved analyses list check (unconfigured degraded state works safely offline/without key)
    const aiStatRes = await h.dispatch({ type: "TT_GET_AI_STATUS" });
    assert.equal(aiStatRes.ok, true);
    assert.equal(aiStatRes.aiStatus.ready, false);

    const aiListRes = await h.dispatch({ type: "TT_GET_AI_ANALYSES", limit: 5 });
    assert.equal(aiListRes.ok, true);
    assert.ok(Array.isArray(aiListRes.analyses));

    // Test E: Kill real companion -> SW reports "unavailable" (distinct from "disconnected"), Personal Mode keeps working -> Restart companion -> recovers
    daemon.child.kill();
    await new Promise(r => setTimeout(r, 400));
    daemon = null;

    const offlineDev = await h.dispatch({ type: "TT_GET_DEVELOPER_STATE" });
    assert.equal(offlineDev.ok, true);
    assert.equal(offlineDev.companion.connected, false);
    assert.equal(offlineDev.companion.status, "unavailable");

    const personalStillWorks = await h.dispatch({ type: "TT_GET_STATE", tabId: 1 });
    assert.equal(personalStillWorks.ok, true);

    // Restart companion on exact same port & SQLite DB -> same session token recovers from SQLite!
    daemon = await startCompanionDaemon({ port, dataDir: tempRoot });
    const recoveredDev = await h.dispatch({ type: "TT_GET_DEVELOPER_STATE" });
    assert.equal(recoveredDev.ok, true);
    assert.equal(recoveredDev.companion.connected, true);
    assert.equal(recoveredDev.companion.status, "connected");
  } finally {
    globalThis.fetch = origFetch;
    if (daemon?.child) {
      try { daemon.child.kill(); } catch {}
    }
    delete globalThis.chrome;
    await fs.rm(tempRoot, { recursive: true, force: true }).catch(() => {});
  }
});

