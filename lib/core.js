/**
 * TokenTrace shared deterministic primitives.
 * No raw credential should be returned by a matching or alert-building function.
 */

export const MAX_VALUE_LENGTH = 8192;
export const MAX_CANDIDATES_PER_REQUEST = 250;
export const MAX_JSON_DEPTH = 6;
export const MAX_VARIANTS_PER_VALUE = 8;
export const MAX_RAW_BODY_BYTES = 100 * 1024;

export function normalizeExactOrigin(value) {
  if (typeof value !== "string" || !value || value !== value.trim()) return null;
  try {
    const parsed = new URL(value);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed.origin === value ? parsed.origin : null;
  } catch {
    return null;
  }
}

const AUTH_NAME = /(access.?token|refresh.?token|auth.?token|id.?token|jwt|bearer|session.?id|(^|[_-])token($|[_-])|credential|^sid$)/i;
const JWT_PATTERN = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;
const LONG_TOKEN_PATTERN = /^[A-Za-z0-9_~+/.=-]{24,}$/;

export function safeSourceLabel(keyName, candidateKind) {
  const name = String(keyName || "").toLowerCase();
  if (name.includes("refresh")) return "refresh_token";
  if (name.includes("access")) return "access_token";
  if (name.includes("jwt")) return "jwt";
  if (name.includes("session")) return "session_credential";
  if (name.includes("auth")) return "auth_token";
  if (name.includes("bearer")) return "bearer_token";
  return candidateKind === "high_entropy_candidate" ? "high_entropy_value" : "credential_value";
}

function shannonEntropy(value) {
  if (!value) return 0;
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function classifyCredentialCandidate(value, keyName = "") {
  if (typeof value !== "string") return null;
  const candidate = value.trim();
  if (!candidate || candidate.length > MAX_VALUE_LENGTH || candidate.length < 12) return null;

  if (AUTH_NAME.test(keyName)) return { kind: "auth_named", confidence: "high" };
  if (JWT_PATTERN.test(candidate)) return { kind: "jwt_shaped", confidence: "high" };

  const diversity = new Set(candidate).size;
  if (candidate.length >= 32 && LONG_TOKEN_PATTERN.test(candidate) &&
      shannonEntropy(candidate) >= 3.5 && diversity >= 12) {
    return { kind: "high_entropy_candidate", confidence: "medium" };
  }
  return null;
}

function safeDecodeURIComponent(value) {
  try { return decodeURIComponent(value); } catch { return null; }
}

function safeBase64Decode(value) {
  if (typeof value !== "string" || value.length < 24 || value.length > MAX_VALUE_LENGTH) return null;
  if (!/^[A-Za-z0-9+/_=-]+$/.test(value)) return null;
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!decoded || decoded === value || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decoded)) return null;
    return decoded;
  } catch { return null; }
}

/** Generate a small, bounded set of representations. */
export function valueVariants(value) {
  if (typeof value !== "string" || value.length > MAX_VALUE_LENGTH) return [];
  const values = new Set();
  const add = v => {
    if (typeof v === "string" && v.length >= 12 && v.length <= MAX_VALUE_LENGTH) values.add(v);
  };
  add(value);
  add(safeDecodeURIComponent(value));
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
  return [...values].slice(0, MAX_VARIANTS_PER_VALUE);
}

const CONTROL_CHAR_PATTERN = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const PLAIN_TOKEN_BODY_PATTERN = /^[A-Za-z0-9_.~+/=%-]+$/;

function toByteView(bytes) {
  if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
  if (ArrayBuffer.isView(bytes)) return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return null;
}

function decodeStrictUtf8RawChunks(rawItems) {
  const views = [];
  let totalBytes = 0;
  for (const item of rawItems) {
    if (!item?.bytes) continue; // file uploads are not read or persisted
    const view = toByteView(item.bytes);
    if (!view) continue;
    totalBytes += view.byteLength;
    // Skip the entire raw body when it exceeds 100 KiB; never parse a partial prefix.
    if (totalBytes > MAX_RAW_BODY_BYTES) return null;
    views.push(view);
  }
  if (!totalBytes) return "";
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const view of views) {
    if (view.includes(0)) return null;
    merged.set(view, offset);
    offset += view.byteLength;
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return CONTROL_CHAR_PATTERN.test(text) ? null : text;
  } catch {
    return null;
  }
}

function walkJson(value, out, depth = 0, keyName = "") {
  if (out.length >= MAX_CANDIDATES_PER_REQUEST || depth > MAX_JSON_DEPTH) return;
  if (typeof value === "string") {
    out.push({ value, keyName });
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) walkJson(item, out, depth + 1, keyName);
  } else if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) walkJson(child, out, depth + 1, key);
  }
}

function parseBodyText(text, out) {
  if (typeof text !== "string" || !text) return;
  const trimmed = text.trim();
  if (!trimmed) return;

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      walkJson(JSON.parse(trimmed), out);
    } catch {}
    return;
  }

  if (trimmed.includes("=") && !trimmed.includes("\n") && !/^[A-Za-z0-9+/_-]+=*$/.test(trimmed)) {
    try {
      const params = new URLSearchParams(trimmed);
      let count = 0;
      for (const [key, value] of params.entries()) {
        out.push({ value, keyName: key });
        if (++count >= MAX_CANDIDATES_PER_REQUEST) return;
      }
      if (count > 0) return;
    } catch {}
  }

  // Plain-text body is inspected only when the entire trimmed body is a single token-like value.
  if (trimmed.length >= 12 && trimmed.length <= MAX_VALUE_LENGTH && PLAIN_TOKEN_BODY_PATTERN.test(trimmed)) {
    out.push({ value: trimmed, keyName: "unlabelled_body_value" });
  }
}

/** Extract candidate strings from a webRequest event. This function is intentionally bounded. */
export function extractRequestCandidates(details) {
  const out = [];
  if (!details || typeof details !== "object") return out;
  try {
    const url = new URL(details.url);
    for (const [keyName, value] of url.searchParams.entries()) {
      out.push({ value, keyName: keyName || "url_parameter" });
      if (out.length >= MAX_CANDIDATES_PER_REQUEST) return out;
    }
    // Path segments are considered only when they are token-like; common static paths are ignored.
    for (const segment of url.pathname.split("/").filter(Boolean)) {
      if (JWT_PATTERN.test(segment) || (segment.length >= 32 && LONG_TOKEN_PATTERN.test(segment))) {
        out.push({ value: segment, keyName: "url_path_segment" });
      }
      if (out.length >= MAX_CANDIDATES_PER_REQUEST) return out;
    }
  } catch {}

  const body = details.requestBody;
  if (!body || body.error) return out.slice(0, MAX_CANDIDATES_PER_REQUEST);

  if (body.formData && typeof body.formData === "object") {
    for (const [keyName, values] of Object.entries(body.formData)) {
      for (const value of Array.isArray(values) ? values : [values]) {
        if (typeof value === "string") out.push({ value, keyName });
        if (out.length >= MAX_CANDIDATES_PER_REQUEST) return out;
      }
    }
  }

  if (Array.isArray(body.raw)) {
    const decoded = decodeStrictUtf8RawChunks(body.raw);
    if (decoded !== null) parseBodyText(decoded, out);
  }

  return out.slice(0, MAX_CANDIDATES_PER_REQUEST);
}

export async function importHmacKey(keyBytes) {
  return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

export async function hmacFingerprint(cryptoKey, value) {
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
  return [...new Uint8Array(signature)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function fingerprintVariants(cryptoKey, value) {
  const hashes = [];
  for (const variant of valueVariants(value)) hashes.push(await hmacFingerprint(cryptoKey, variant));
  return hashes;
}

export function isUnapprovedDestination(sourceOrigin, destinationOrigin, approvedOrigins = []) {
  const src = normalizeExactOrigin(sourceOrigin);
  const dst = normalizeExactOrigin(destinationOrigin);
  if (!src || !dst) return true;
  if (src === dst) return false;
  if (!Array.isArray(approvedOrigins)) return true;
  return !approvedOrigins.some(origin => normalizeExactOrigin(origin) === dst);
}

/** Create an alert with sanitized metadata only. Never pass a raw value or hash here. */
export function buildExposureAlert({ source, destinationOrigin, method, requestId, timestamp = new Date().toISOString() }) {
  return {
    id: crypto.randomUUID(),
    type: "credential_exposure",
    severity: source.candidateKind === "high_entropy_candidate" ? "medium" : "high",
    title: source.candidateKind === "high_entropy_candidate" ? "Credential-like value exposure detected" : "Login credential exposure detected",
    sourceOrigin: source.sourceOrigin,
    sourceType: source.sourceType,
    sourceLabel: source.sourceLabel,
    candidateKind: source.candidateKind,
    destinationOrigin,
    method: String(method || "UNKNOWN").slice(0, 12),
    requestId: String(requestId || "").slice(0, 80),
    matchType: "exact_hmac_fingerprint",
    timestamp,
    credentialValueStored: false,
    credentialValueTransmitted: false
  };
}
