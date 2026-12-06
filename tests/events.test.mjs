import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALLOWED_CANDIDATE_KINDS,
  ALLOWED_CANDIDATE_LABELS,
  ALLOWED_CANDIDATE_SOURCES,
  ALLOWED_MATCH_TYPES,
  ALL_REQUEST_METHODS,
  createBrowserExposureEvent,
  normalizeCandidateLabel,
  normalizeCandidateSource,
  normalizeHttpMethod,
  validateBrowserExposureEvent,
  validateExactHttpOrigin
} from "../lib/events.js";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const schemaPath = path.join(projectRoot, "shared", "contracts", "browser-exposure.v1.schema.json");

function makeSampleAlert(overrides = {}) {
  return {
    id: "alert-123",
    type: "credential_exposure",
    severity: "high",
    title: "Login credential exposure detected",
    sourceOrigin: "https://app.example",
    sourceType: "localStorage",
    sourceLabel: "access_token",
    candidateKind: "auth_named",
    destinationOrigin: "https://collector.example",
    method: "POST",
    requestId: "req-secret-999",
    matchType: "exact_hmac_fingerprint",
    timestamp: "2026-12-06T10:32:01.120Z",
    credentialValueStored: false,
    credentialValueTransmitted: false,
    ...overrides
  };
}

test("Phase 1 Test A: valid browser event matches schema contract and envelope structure", async () => {
  const schema = JSON.parse(await fs.readFile(schemaPath, "utf8"));
  assert.equal(schema.properties.schema_version.const, "1.0");
  assert.equal(schema.properties.event_type.const, "browser.exposure.observed");
  assert.equal(schema.additionalProperties, false);
  assert.equal(schema.properties.payload.additionalProperties, false);

  const result = createBrowserExposureEvent(makeSampleAlert());
  assert.equal(result.ok, true);
  const evt = result.event;
  assert.equal(evt.schema_version, "1.0");
  assert.match(evt.event_id, new RegExp(schema.properties.event_id.pattern));
  assert.equal(evt.event_type, "browser.exposure.observed");
  assert.match(evt.occurred_at, new RegExp(schema.properties.occurred_at.pattern));
  assert.deepEqual(evt.producer, { component: "chrome-extension", version: "2.0.0" });
  assert.equal("device_ref" in evt, false);
  assert.equal("requestId" in evt, false);
  assert.equal("requestId" in evt.payload, false);
  assert.deepEqual(evt.payload, {
    source_origin: "https://app.example",
    destination_origin: "https://collector.example",
    request_method: "POST",
    candidate_source: "localStorage",
    candidate_kind: "auth_named",
    candidate_label: "access_token",
    match_type: "exact_hmac_fingerprint"
  });

  // Verify every payload enum aligns with the JSON Schema
  assert.deepEqual(schema.properties.payload.properties.request_method.enum, ALL_REQUEST_METHODS);
  assert.deepEqual(schema.properties.payload.properties.candidate_source.enum, ALLOWED_CANDIDATE_SOURCES);
  assert.deepEqual(schema.properties.payload.properties.candidate_kind.enum, ALLOWED_CANDIDATE_KINDS);
  assert.deepEqual(schema.properties.payload.properties.candidate_label.enum, ALLOWED_CANDIDATE_LABELS);
  assert.deepEqual(schema.properties.payload.properties.match_type.enum, ALLOWED_MATCH_TYPES);

  const validation = validateBrowserExposureEvent(evt);
  assert.equal(validation.ok, true);
});

test("Phase 1 Test B: origin validation rejects paths, queries, fragments, embedded credentials, and unsupported schemes", () => {
  const unsafeOrigins = [
    "",
    "   ",
    "not-a-url",
    "ftp://files.example",
    "javascript:alert(1)",
    "chrome-extension://abcdef/ui/panel.html",
    "file:///C:/secrets.txt",
    "https://app.example/",
    "https://app.example/api/login",
    "https://app.example?token=secret",
    "https://app.example#access_token=secret",
    "https://user:pass@app.example",
    "https://user@app.example",
    " https://app.example ",
    "https://app.example:443"
  ];

  for (const badOrigin of unsafeOrigins) {
    assert.equal(validateExactHttpOrigin(badOrigin), null, `Expected origin rejection: ${badOrigin}`);
    const res1 = createBrowserExposureEvent(makeSampleAlert({ sourceOrigin: badOrigin }));
    assert.equal(res1.ok, false, `Expected sourceOrigin rejection: ${badOrigin}`);
    const res2 = createBrowserExposureEvent(makeSampleAlert({ destinationOrigin: badOrigin }));
    assert.equal(res2.ok, false, `Expected destinationOrigin rejection: ${badOrigin}`);
  }

  // Valid exact origins including explicit non-default port, multi-label subdomain, and IPv4 loopback
  assert.equal(validateExactHttpOrigin("http://127.0.0.1:4173"), "http://127.0.0.1:4173");
  assert.equal(validateExactHttpOrigin("https://app.example:8443"), "https://app.example:8443");
  assert.equal(
    createBrowserExposureEvent(makeSampleAlert({ sourceOrigin: "https://customer-portal.us-east-1.amazonaws.com" })).ok,
    true
  );
});

test("Phase 1 Test C: candidate metadata validation enforces allowlists and maps unknown labels/methods safely", () => {
  // Valid source mapping including v0.1 "cookie" -> "document.cookie"
  assert.equal(normalizeCandidateSource("localStorage"), "localStorage");
  assert.equal(normalizeCandidateSource("sessionStorage"), "sessionStorage");
  assert.equal(normalizeCandidateSource("cookie"), "document.cookie");
  assert.equal(normalizeCandidateSource("document.cookie"), "document.cookie");
  assert.equal(normalizeCandidateSource("indexedDB"), null);

  const fromCookie = createBrowserExposureEvent(makeSampleAlert({
    sourceType: "cookie",
    sourceLabel: "arbitrary_secret_cookie_name_xyz",
    candidateKind: "auth_named",
    method: "trace"
  }));
  assert.equal(fromCookie.ok, true);
  assert.equal(fromCookie.event.payload.candidate_source, "document.cookie");
  assert.equal(fromCookie.event.payload.candidate_label, "credential_value");
  assert.equal(fromCookie.event.payload.request_method, "OTHER");

  // High-entropy unknown label maps to high_entropy_value
  assert.equal(normalizeCandidateLabel("weird_custom_key_123", "high_entropy_candidate"), "high_entropy_value");
  assert.equal(normalizeHttpMethod(" delete "), "DELETE");
  assert.equal(normalizeHttpMethod("PROPFIND"), "OTHER");

  // Unknown candidate source / kind / match type rejected
  assert.equal(createBrowserExposureEvent(makeSampleAlert({ sourceType: "windowName" })).ok, false);
  assert.equal(createBrowserExposureEvent(makeSampleAlert({ candidateKind: "guess_category" })).ok, false);
  assert.equal(createBrowserExposureEvent(makeSampleAlert({ matchType: "sliding_window_16b" })).ok, false);
});

test("Phase 1 Test D: no-secret event construction strips and rejects raw credentials, HMAC hashes, cookies, queries, and bodies", () => {
  const dummyToken = "tt-demo-access+token/7f9a1b2c3d4e5f6g7h8i9j0k";
  const fakeHmacHash = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff";
  const fakeCookie = "sid=super_secret_cookie_value_998877; HttpOnly";
  const fakeQuery = "?access_token=" + dummyToken;
  const fakeBody = JSON.stringify({ token: dummyToken, session: "secret" });
  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  // Even if untrusted properties or unsafe label strings are passed in the input alert, none leak into output
  const res = createBrowserExposureEvent(makeSampleAlert({
    sourceLabel: dummyToken,
    rawValue: dummyToken,
    value: dummyToken,
    fingerprint: fakeHmacHash,
    fingerprints: [fakeHmacHash],
    cookie: fakeCookie,
    query: fakeQuery,
    requestBody: fakeBody,
    headers: { Authorization: `Bearer ${dummyToken}` },
    url: `https://collector.example/collect${fakeQuery}`
  }));

  assert.equal(res.ok, true);
  const serialized = JSON.stringify(res.event);
  assert.equal(serialized.includes(dummyToken), false);
  assert.equal(serialized.includes(fakeHmacHash), false);
  assert.equal(serialized.includes(fakeCookie), false);
  assert.equal(serialized.includes(fakeQuery), false);
  assert.equal(serialized.includes(fakeBody), false);
  assert.equal(serialized.includes("req-secret-999"), false);
  assert.equal(res.event.payload.candidate_label, "credential_value");

  // Direct validator rejects events tampered with 64-hex hash, JWT, extra keys, or URL query/fragment
  const tamperedHash = structuredClone(res.event);
  tamperedHash.payload.extra_hash = fakeHmacHash;
  assert.equal(validateBrowserExposureEvent(tamperedHash).ok, false);

  const tamperedJwt = structuredClone(res.event);
  tamperedJwt.payload.candidate_label = fakeJwt;
  assert.equal(validateBrowserExposureEvent(tamperedJwt).ok, false);
});
