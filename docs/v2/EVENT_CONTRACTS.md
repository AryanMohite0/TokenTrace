# TokenTrace 2.0 — Event Contracts & Transport Specification

> **Contract Version:** `schema_version = "1.0"`  
> **Canonical Browser Schema:** [browser-exposure.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/browser-exposure.v1.schema.json) (`lib/events.js`)

---

## 1. Canonical Browser Event Envelope (`browser.exposure.observed`)

```json
{
  "schema_version": "1.0",
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_type": "browser.exposure.observed",
  "occurred_at": "2026-12-06T10:32:01.120Z",
  "producer": {
    "component": "chrome-extension",
    "version": "2.0.0"
  },
  "payload": {
    "source_origin": "https://app.example",
    "destination_origin": "https://collector.example",
    "request_method": "POST",
    "candidate_source": "localStorage",
    "candidate_kind": "auth_named",
    "candidate_label": "access_token",
    "match_type": "exact_hmac_fingerprint"
  }
}
```

- **No hardware/device identifier in extension events:** The extension does not invent or expose a stable hardware identifier. Phase 2's authenticated FastAPI companion associates accepted events with its locally paired device identity server-side.
- **Additional properties forbidden:** Both the envelope and `payload` enforce `additionalProperties: false` (`<= 16 KiB` serialized UTF-8 per event).

### Registered Event Types
1. `browser.exposure.observed` (`producer.component = "chrome-extension"`, implemented in Phase 1; [browser-exposure.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/browser-exposure.v1.schema.json))
2. `network.connection.observed` (`producer.component = "docker-zeek-parser"`, implemented in Phase 3; [network-connection.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-connection.v1.schema.json))
3. `network.dns.observed` (`producer.component = "docker-zeek-parser"`, implemented in Phase 3; [network-dns.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-dns.v1.schema.json))
4. `network.tls.observed` (`producer.component = "docker-zeek-parser"`, implemented in Phase 3; [network-tls.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-tls.v1.schema.json))
5. `network.http.observed` (`producer.component = "docker-zeek-parser"`, implemented in Phase 3; [network-http.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-http.v1.schema.json))
6. `network.protocol_anomaly.observed` (`producer.component = "docker-zeek-parser"`, implemented in Phase 3; [network-protocol-anomaly.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-protocol-anomaly.v1.schema.json))
7. `exposure.correlation.created` (`producer.component = "correlation-engine"`, implemented in Phase 4; [exposure-correlation.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/exposure-correlation.v1.schema.json))
8. `investigation.created` (`producer.component = "companion-api"`, Phase 5+)
9. `ai.analysis.completed` (`producer.component = "gemini-copilot"`, implemented in Phase 6; [ai-analysis.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/ai-analysis.v1.schema.json))

## 2. Allowlists & Forbidden Fields

- **`browser.exposure.observed` (`payload`):**
  - `source_origin`, `destination_origin`: Exact HTTP(S) origins only (`scheme://host[:port]`, no embedded credentials, no path, no query string, no fragment).
  - `request_method`: `GET | POST | PUT | PATCH | DELETE | HEAD | OPTIONS | OTHER` (unsupported methods normalize to `OTHER`).
  - `candidate_source`: `localStorage | sessionStorage | document.cookie` (v0.1 `"cookie"` maps to `"document.cookie"`).
  - `candidate_kind`: `auth_named | jwt_shaped | high_entropy_candidate`.
  - `candidate_label`: Allowlist (`access_token`, `refresh_token`, `id_token`, `auth_token`, `bearer_token`, `jwt`, `session_credential`, `high_entropy_value`, `credential_value`). Arbitrary storage keys map to `credential_value` (or `high_entropy_value`).
  - `match_type`: `exact_hmac_fingerprint | exact_canonicalized_match`.
  - **Forbids:** Raw credentials, raw candidate values, 64-hex HMAC hashes, complete request URLs, query strings, request bodies, cookie values, storage snapshots, headers, `requestId`, and arbitrary response data.
- **`network.*.observed`:** Managed inside the local companion by Docker Zeek parser (`docker_visible_traffic`, `container_originated_traffic`, `windows_host_outside_capture_scope`, `unknown_capture_scope`). **Forbids** HTTP `uri` query strings, `Cookie`/`Authorization` headers, HTTP bodies, and arbitrary raw Zeek logs.
- **`exposure.correlation.created` (Phase 4):** Versioned record linking `browser_event_id`, nullable `zeek_run_id`, `outcome` (`correlated | ambiguous | uncorrelated | insufficient_evidence | outside_capture_scope | network_telemetry_unavailable`), `capture_scope`, and `provenance` (`rule_version`, `time_window_seconds`, `matched_signals`, `unavailable_fields`, `contradictions`, `candidate_count`, `candidate_zeek_uids`, `candidate_network_event_ids`, bounded `explanation`). **Forbids** `?`, `#`, `@`, control chars, 64-hex hashes, raw secrets, cookies, and full request URLs.
- **Ingestion & Correlation Endpoints:**
  - Browser pairing (`POST /api/v1/pair`) consumes a single-use in-memory code (`3m` TTL, `5` max attempts) and returns a `secrets.token_urlsafe(32)` bearer token (`8h` TTL), stored exclusively in `chrome.storage.session` on the extension side and as a 64-hex SHA-256 `token_digest` in SQLite `pairing_sessions`.
  - Browser batches (`POST /api/v1/browser-observations/batch`) enforce strict `Host: 127.0.0.1:<port>`, exact `Origin: chrome-extension://<configured-extension-id>`, `X-TokenTrace-Client: tokentrace-extension/2.0.0`, streaming `256 KiB` body limit, `100` events/batch, `16 KiB`/event, idempotency on `event_id`, and durable DB commit prior to returning `acceptedEventIds`.
  - Phase 3 network sensor routes (`/api/v1/network-sensor/*`, `/api/v1/network-observations`), Phase 4 correlation/timeline routes (`POST /api/v1/correlations/run`, `GET /api/v1/correlations`, `GET /api/v1/timeline`), Phase 5 lab routes (`/api/v1/lab/*`), and Phase 6 Gemini Copilot routes (`GET /api/v1/ai/status`, `POST /api/v1/ai/preview`, `POST /api/v1/ai/analyze`, `GET /api/v1/ai/analyses`) enforce the same loopback Host, exact Chrome extension Origin, `X-TokenTrace-Client`, and Bearer session authentication.
- **`ai.analysis.completed` (Phase 6):** Optional, consent-gated investigation explanation linked to an existing `browser_event_id`, nullable `correlation_id`, deterministic `preview_digest`, `deterministic_outcome`, `capture_scope`, and validated `interpretation` (`summary`, `evidence_assessment`, `uncertainty_notes`, `recommended_next_steps`, `cited_evidence_ids`). Every `cited_evidence_ids` value must match an ID present in the sanitized preview (`allowed_evidence_ids`), `evidence_assessment` cannot escalate deterministic outcomes (e.g., cannot upgrade `outside_capture_scope` or `insufficient_evidence` to `confirmed_exfiltration_candidate`), and zero raw secrets, cookies, bodies, full query/fragment URLs, 64-hex hashes, or `GEMINI_API_KEY` material may appear.
