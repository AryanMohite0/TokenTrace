/**
 * TokenTrace 2.0 — Browser exposure event factory and contract validator.
 * Maps sanitized v0.1 deterministic alerts into versioned browser.exposure.observed events.
 * Never accesses raw credential values, HMAC vaults, request bodies, or full URLs.
 */

import { normalizeExactOrigin } from "./core.js";

export const EVENT_SCHEMA_VERSION = "1.0";
export const EVENT_TYPE_BROWSER_EXPOSURE = "browser.exposure.observed";
export const PRODUCER_COMPONENT = "chrome-extension";
export const PRODUCER_VERSION = "2.0.0";
export const MAX_EVENT_BYTES = 16 * 1024;

export const ALLOWED_HTTP_METHODS = Object.freeze([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS"
]);
export const ALL_REQUEST_METHODS = Object.freeze([...ALLOWED_HTTP_METHODS, "OTHER"]);

export const ALLOWED_CANDIDATE_SOURCES = Object.freeze([
  "localStorage",
  "sessionStorage",
  "document.cookie"
]);

export const ALLOWED_CANDIDATE_KINDS = Object.freeze([
  "auth_named",
  "jwt_shaped",
  "high_entropy_candidate"
]);

export const ALLOWED_CANDIDATE_LABELS = Object.freeze([
  "access_token",
  "refresh_token",
  "id_token",
  "auth_token",
  "bearer_token",
  "jwt",
  "session_credential",
  "high_entropy_value",
  "credential_value"
]);

export const ALLOWED_MATCH_TYPES = Object.freeze([
  "exact_hmac_fingerprint",
  "exact_canonicalized_match"
]);

const HTTP_METHOD_SET = new Set(ALLOWED_HTTP_METHODS);
const REQUEST_METHOD_SET = new Set(ALL_REQUEST_METHODS);
const CANDIDATE_SOURCE_SET = new Set(ALLOWED_CANDIDATE_SOURCES);
const CANDIDATE_KIND_SET = new Set(ALLOWED_CANDIDATE_KINDS);
const CANDIDATE_LABEL_SET = new Set(ALLOWED_CANDIDATE_LABELS);
const MATCH_TYPE_SET = new Set(ALLOWED_MATCH_TYPES);

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const UTC_ISO_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const HEX_64_REGEX = /[a-f0-9]{64}/i;
const JWT_LIKE_REGEX = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

const ENVELOPE_KEYS = ["schema_version", "event_id", "event_type", "occurred_at", "producer", "payload"];
const PRODUCER_KEYS = ["component", "version"];
const PAYLOAD_KEYS = [
  "source_origin",
  "destination_origin",
  "request_method",
  "candidate_source",
  "candidate_kind",
  "candidate_label",
  "match_type"
];

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(obj, expectedKeys) {
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.length) return false;
  return expectedKeys.every(k => Object.prototype.hasOwnProperty.call(obj, k));
}

/**
 * Validate an exact HTTP(S) origin with no credentials, path, query, or fragment.
 * Reuses lib/core.js normalizeExactOrigin and enforces explicit URL part checks.
 */
export function validateExactHttpOrigin(value) {
  const normalized = normalizeExactOrigin(value);
  if (!normalized || normalized.length > 512) return null;
  try {
    const parsed = new URL(normalized);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    if (!parsed.hostname || parsed.username || parsed.password) return null;
    if (parsed.pathname !== "/" || parsed.search || parsed.hash) return null;
    if (parsed.origin !== normalized) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

export function normalizeHttpMethod(method) {
  if (typeof method !== "string") return "OTHER";
  const upper = method.trim().toUpperCase();
  return HTTP_METHOD_SET.has(upper) ? upper : "OTHER";
}

export function normalizeCandidateSource(sourceType) {
  if (sourceType === "localStorage" || sourceType === "sessionStorage") return sourceType;
  if (sourceType === "cookie" || sourceType === "document.cookie") return "document.cookie";
  return null;
}

export function normalizeCandidateLabel(label, candidateKind) {
  if (typeof label === "string") {
    const normalized = label.trim().toLowerCase();
    if (CANDIDATE_LABEL_SET.has(normalized)) return normalized;
  }
  return candidateKind === "high_entropy_candidate" ? "high_entropy_value" : "credential_value";
}

export function normalizeMatchType(matchType) {
  if (typeof matchType !== "string") return null;
  const normalized = matchType.trim();
  return MATCH_TYPE_SET.has(normalized) ? normalized : null;
}

export function normalizeUtcTimestamp(timestamp) {
  if (timestamp === undefined || timestamp === null) return new Date().toISOString();
  if (typeof timestamp !== "string" || !timestamp.trim()) return null;
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

const ORIGIN_FIELD_PATHS = new Set(["event.payload.source_origin", "event.payload.destination_origin"]);

function collectUnsafeStringReasons(value, pathLabel, reasons) {
  if (typeof value === "string") {
    if (HEX_64_REGEX.test(value)) reasons.push(`${pathLabel} contains 64-hex fingerprint pattern`);
    if (CONTROL_CHAR_REGEX.test(value)) reasons.push(`${pathLabel} contains control characters`);
    if (!ORIGIN_FIELD_PATHS.has(pathLabel) && JWT_LIKE_REGEX.test(value)) {
      reasons.push(`${pathLabel} contains JWT-like token pattern`);
    }
    if (value.includes("?") || value.includes("#") || value.includes("@")) {
      reasons.push(`${pathLabel} contains forbidden URL/credential delimiter`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => collectUnsafeStringReasons(item, `${pathLabel}[${idx}]`, reasons));
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      collectUnsafeStringReasons(v, `${pathLabel}.${k}`, reasons);
    }
  }
}

/**
 * Validate a browser.exposure.observed v1.0 event against the JSON Schema contract
 * and strict zero-leak invariants.
 */
export function validateBrowserExposureEvent(event) {
  const errors = [];
  if (!isPlainObject(event)) {
    return { ok: false, errors: ["Event must be a plain object"] };
  }
  if (!hasExactKeys(event, ENVELOPE_KEYS)) {
    errors.push("Event envelope keys do not match contract");
  }
  if (event.schema_version !== EVENT_SCHEMA_VERSION) {
    errors.push("Invalid schema_version");
  }
  if (typeof event.event_id !== "string" || !UUID_REGEX.test(event.event_id)) {
    errors.push("Invalid event_id UUID");
  }
  if (event.event_type !== EVENT_TYPE_BROWSER_EXPOSURE) {
    errors.push("Invalid event_type");
  }
  if (typeof event.occurred_at !== "string" || !UTC_ISO_REGEX.test(event.occurred_at) || Number.isNaN(Date.parse(event.occurred_at))) {
    errors.push("Invalid occurred_at UTC ISO-8601 timestamp");
  }

  if (!isPlainObject(event.producer) || !hasExactKeys(event.producer, PRODUCER_KEYS)) {
    errors.push("Invalid producer object");
  } else {
    if (event.producer.component !== PRODUCER_COMPONENT) errors.push("Invalid producer.component");
    if (event.producer.version !== PRODUCER_VERSION) errors.push("Invalid producer.version");
  }

  if (!isPlainObject(event.payload) || !hasExactKeys(event.payload, PAYLOAD_KEYS)) {
    errors.push("Invalid payload keys");
  } else {
    const p = event.payload;
    if (!validateExactHttpOrigin(p.source_origin)) errors.push("Invalid payload.source_origin");
    if (!validateExactHttpOrigin(p.destination_origin)) errors.push("Invalid payload.destination_origin");
    if (typeof p.request_method !== "string" || !REQUEST_METHOD_SET.has(p.request_method)) errors.push("Invalid payload.request_method");
    if (typeof p.candidate_source !== "string" || !CANDIDATE_SOURCE_SET.has(p.candidate_source)) errors.push("Invalid payload.candidate_source");
    if (typeof p.candidate_kind !== "string" || !CANDIDATE_KIND_SET.has(p.candidate_kind)) errors.push("Invalid payload.candidate_kind");
    if (typeof p.candidate_label !== "string" || !CANDIDATE_LABEL_SET.has(p.candidate_label)) errors.push("Invalid payload.candidate_label");
    if (typeof p.match_type !== "string" || !MATCH_TYPE_SET.has(p.match_type)) errors.push("Invalid payload.match_type");
  }

  collectUnsafeStringReasons(event, "event", errors);

  try {
    const encodedBytes = new TextEncoder().encode(JSON.stringify(event)).byteLength;
    if (encodedBytes > MAX_EVENT_BYTES) {
      errors.push(`Event exceeds max serialized size (${encodedBytes} > ${MAX_EVENT_BYTES})`);
    }
  } catch {
    errors.push("Event is not JSON-serializable");
  }

  return errors.length === 0 ? { ok: true, errors: [] } : { ok: false, errors };
}

/**
 * Build and validate a sanitized browser.exposure.observed event from a deterministic v0.1 alert.
 * Ignores requestId and never accepts or copies raw values, bodies, cookies, or fingerprints.
 */
export function createBrowserExposureEvent(alert, options = {}) {
  if (!isPlainObject(alert)) {
    return { ok: false, error: "Alert input must be an object." };
  }

  const sourceOrigin = validateExactHttpOrigin(alert.sourceOrigin);
  if (!sourceOrigin) {
    return { ok: false, error: "Alert sourceOrigin must be an exact HTTP or HTTPS origin." };
  }

  const destinationOrigin = validateExactHttpOrigin(alert.destinationOrigin);
  if (!destinationOrigin) {
    return { ok: false, error: "Alert destinationOrigin must be an exact HTTP or HTTPS origin." };
  }

  const candidateSource = normalizeCandidateSource(alert.sourceType);
  if (!candidateSource) {
    return { ok: false, error: "Alert sourceType is not an allowed candidate source." };
  }

  if (typeof alert.candidateKind !== "string" || !CANDIDATE_KIND_SET.has(alert.candidateKind)) {
    return { ok: false, error: "Alert candidateKind is not an allowed category." };
  }

  const matchType = normalizeMatchType(alert.matchType);
  if (!matchType) {
    return { ok: false, error: "Alert matchType is not an allowed match type." };
  }

  const occurredAt = normalizeUtcTimestamp(alert.timestamp);
  if (!occurredAt) {
    return { ok: false, error: "Alert timestamp must be a valid date string." };
  }

  const eventId = typeof options.eventId === "string" ? options.eventId : crypto.randomUUID();
  const event = {
    schema_version: EVENT_SCHEMA_VERSION,
    event_id: eventId,
    event_type: EVENT_TYPE_BROWSER_EXPOSURE,
    occurred_at: occurredAt,
    producer: {
      component: PRODUCER_COMPONENT,
      version: PRODUCER_VERSION
    },
    payload: {
      source_origin: sourceOrigin,
      destination_origin: destinationOrigin,
      request_method: normalizeHttpMethod(alert.method),
      candidate_source: candidateSource,
      candidate_kind: alert.candidateKind,
      candidate_label: normalizeCandidateLabel(alert.sourceLabel, alert.candidateKind),
      match_type: matchType
    }
  };

  const validation = validateBrowserExposureEvent(event);
  if (!validation.ok) {
    return { ok: false, error: validation.errors.join("; ") };
  }
  return { ok: true, event };
}
