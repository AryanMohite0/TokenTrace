(() => {
  if (window.top !== window) return;

  if (globalThis.__tokenTraceScannerState) {
    globalThis.__tokenTraceScannerState.running = true;
    globalThis.__tokenTraceScannerState.resetSignature();
    void globalThis.__tokenTraceScannerState.scan(true);
    return;
  }

  // Must remain strictly aligned with lib/core.js (manifest.json does not expose lib/core.js as web_accessible_resources).
  const AUTH_NAME = /(access.?token|refresh.?token|auth.?token|id.?token|jwt|bearer|session.?id|(^|[_-])token($|[_-])|credential|^sid$)/i;
  const JWT_PATTERN = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;
  const LONG_TOKEN_PATTERN = /^[A-Za-z0-9_~+/.=-]{24,}$/;
  const MAX_VALUE_LENGTH = 8192;
  const MAX_CANDIDATES_PER_SCAN = 100;
  const MAX_STORAGE_ITEMS = 500;
  const MAX_COOKIE_ITEMS = 200;
  const MAX_VARIANTS = 8;

  let scanning = false;
  let lastSignature = null;
  let running = true;

  function entropy(value) {
    if (!value) return 0;
    const counts = new Map();
    for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
    let result = 0;
    for (const count of counts.values()) {
      const p = count / value.length;
      result -= p * Math.log2(p);
    }
    return result;
  }

  function safeSourceLabel(keyName, candidateKind) {
    const name = String(keyName || "").toLowerCase();
    if (name.includes("refresh")) return "refresh_token";
    if (name.includes("access")) return "access_token";
    if (name.includes("jwt")) return "jwt";
    if (name.includes("session")) return "session_credential";
    if (name.includes("auth")) return "auth_token";
    if (name.includes("bearer")) return "bearer_token";
    return candidateKind === "high_entropy_candidate" ? "high_entropy_value" : "credential_value";
  }

  function classify(value, keyName = "") {
    if (typeof value !== "string") return null;
    const candidate = value.trim();
    if (!candidate || candidate.length < 12 || candidate.length > MAX_VALUE_LENGTH) return null;
    if (AUTH_NAME.test(keyName)) return "auth_named";
    if (JWT_PATTERN.test(candidate)) return "jwt_shaped";
    if (candidate.length >= 32 && LONG_TOKEN_PATTERN.test(candidate) && entropy(candidate) >= 3.5 && new Set(candidate).size >= 12) {
      return "high_entropy_candidate";
    }
    return null;
  }

  function safeDecode(value) {
    try { return decodeURIComponent(value); } catch { return null; }
  }
  function safeBase64Decode(value) {
    if (typeof value !== "string" || value.length < 24 || value.length > MAX_VALUE_LENGTH || !/^[A-Za-z0-9+/_=-]+$/.test(value)) return null;
    try {
      let normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      normalized += "=".repeat((4 - normalized.length % 4) % 4);
      const binary = atob(normalized);
      const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      if (!decoded || decoded === value || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decoded)) return null;
      return decoded;
    } catch { return null; }
  }

  function variants(value) {
    if (typeof value !== "string" || value.length > MAX_VALUE_LENGTH) return [];
    const values = new Set();
    const add = v => { if (typeof v === "string" && v.length >= 12 && v.length <= MAX_VALUE_LENGTH) values.add(v); };
    add(value);
    add(safeDecode(value));
    add(safeBase64Decode(value));
    for (const original of [...values]) {
      try { add(encodeURIComponent(original)); } catch {}
      try {
        const bytes = new TextEncoder().encode(original);
        let binary = "";
        for (const byte of bytes) binary += String.fromCharCode(byte);
        const b64 = btoa(binary);
        add(b64);
        add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, ""));
      } catch {}
    }
    return [...values].slice(0, MAX_VARIANTS);
  }

  async function fingerprint(cryptoKey, value) {
    const result = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
    return [...new Uint8Array(result)].map(byte => byte.toString(16).padStart(2, "0")).join("");
  }

  function readStorage(type, output) {
    try {
      const storage = type === "localStorage" ? window.localStorage : window.sessionStorage;
      const limit = Math.min(storage.length, MAX_STORAGE_ITEMS);
      for (let i = 0; i < limit && output.length < MAX_CANDIDATES_PER_SCAN; i++) {
        const key = storage.key(i);
        if (!key) continue;
        const rawValue = storage.getItem(key);
        const kind = classify(rawValue, key);
        if (kind) output.push({ value: rawValue.trim(), sourceType: type, sourceLabel: safeSourceLabel(key, kind), candidateKind: kind });
      }
    } catch { /* storage may be unavailable or sandboxed */ }
  }

  function readCookies(output) {
    try {
      const parts = document.cookie.split(";").slice(0, MAX_COOKIE_ITEMS);
      for (const part of parts) {
        if (output.length >= MAX_CANDIDATES_PER_SCAN) break;
        const separator = part.indexOf("=");
        if (separator < 1) continue;
        const name = part.slice(0, separator).trim();
        const value = part.slice(separator + 1).trim();
        const kind = classify(value, name);
        if (kind) output.push({ value, sourceType: "cookie", sourceLabel: safeSourceLabel(name, kind), candidateKind: kind });
      }
    } catch { /* cookie access may be restricted */ }
  }

  async function scan(force = false) {
    if (!running || scanning || !/^https?:$/.test(location.protocol)) return;
    const scanOrigin = location.origin;
    scanning = true;
    try {
      const response = await chrome.runtime.sendMessage({ type: "TT_GET_HMAC_KEY" });
      if (!response?.ok || !response.key || !running || location.origin !== scanOrigin) return;

      const keyBytes = Uint8Array.from(atob(response.key), c => c.charCodeAt(0));
      if (keyBytes.length !== 32) return;
      const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

      const candidates = [];
      readStorage("localStorage", candidates);
      readStorage("sessionStorage", candidates);
      readCookies(candidates);

      const fingerprinted = [];
      for (const candidate of candidates.slice(0, MAX_CANDIDATES_PER_SCAN)) {
        const hashes = [];
        for (const variant of variants(candidate.value)) hashes.push(await fingerprint(cryptoKey, variant));
        fingerprinted.push({
          sourceType: candidate.sourceType,
          sourceLabel: candidate.sourceLabel,
          candidateKind: candidate.candidateKind,
          fingerprints: [...new Set(hashes)]
        });
      }

      if (!running || location.origin !== scanOrigin) return;

      // Do not send raw values; hashes and safe metadata are the only candidate data sent to the worker.
      const signature = fingerprinted.map(item => `${item.sourceType}:${item.sourceLabel}:${item.candidateKind}:${item.fingerprints.join(",")}`).join("|");
      if (force || signature !== lastSignature) {
        const regResponse = await chrome.runtime.sendMessage({
          type: "TT_REGISTER_FINGERPRINTS",
          sourceOrigin: scanOrigin,
          candidates: fingerprinted
        });
        if (regResponse?.ok) lastSignature = signature;
      }
    } catch {
      // Never log candidate values or caught payloads.
    } finally {
      scanning = false;
    }
  }

  let timer = null;
  function ensureTimer() {
    if (running && !timer) {
      timer = setInterval(() => { if (running && !document.hidden) void scan(); }, 15000);
    }
  }
  function stopTimer() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  chrome.runtime.onMessage.addListener(message => {
    if (message?.type === "TOKEN_TRACE_RESCAN") {
      running = true;
      ensureTimer();
      void scan(true);
    }
    if (message?.type === "TOKEN_TRACE_STOP") {
      running = false;
      lastSignature = null;
      stopTimer();
    }
  });

  void scan();
  // Re-scan periodically while active to notice credentials created after login without hooking page APIs.
  ensureTimer();
  window.addEventListener("pagehide", stopTimer);
  window.addEventListener("pageshow", event => {
    if (event.persisted) ensureTimer();
    if (running && !document.hidden) void scan();
  });
  document.addEventListener("visibilitychange", () => { if (running && !document.hidden) void scan(); });
  globalThis.__tokenTraceScannerState = {
    get running() { return running; },
    set running(value) { running = Boolean(value); },
    resetSignature() { lastSignature = null; ensureTimer(); },
    scan
  };
})();
