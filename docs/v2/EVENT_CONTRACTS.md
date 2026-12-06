# TokenTrace 2.0 — Event Contracts & Transport Specification

> **Contract Version:** `schema_version = "1.0"`

---

## 1. Canonical Event Envelope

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
  "device_ref": "random-local-pseudonym",
  "payload": {}
}
```

### Registered Event Types
1. `browser.exposure.observed` (`producer.component = "chrome-extension"`)
2. `network.connection.observed` (`producer.component = "docker-zeek-parser"`)
3. `network.dns.observed` (`producer.component = "docker-zeek-parser"`)
4. `network.tls.observed` (`producer.component = "docker-zeek-parser"`)
5. `network.http.observed` (`producer.component = "docker-zeek-parser"`)
6. `exposure.correlation.created` (`producer.component = "correlation-engine"`)
7. `investigation.created` (`producer.component = "companion-api"`)
8. `ai.analysis.completed` (`producer.component = "gemini-copilot"`)

## 2. Allowlists & Forbidden Fields

- **`browser.exposure.observed`:** `finding_id`, `source_origin`, `destination_origin`, `request_method`, `candidate_source_type`, `safe_candidate_label`, `candidate_category`, `matching_method`, `severity`, `title`, `tab_session_ref`. **Forbids** raw credentials, 64-hex HMAC hashes, query strings, request bodies, cookie values.
- **`network.*.observed`:** `capture_scope` (e.g., `docker_desktop_eth0`), `zeek_uid`, `ts`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, plus type-specific metadata (`host`, `method`, `status_code`, `request_body_len`, `response_body_len`, `query_name`, `answers`, `server_name`, `tls_version`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`). **Forbids** HTTP `uri` query strings, `Cookie`/`Authorization` headers, HTTP bodies, and arbitrary raw Zeek logs.
- **Ingestion Authentication:** Browser batches (`POST /api/v1/events/batch`) authenticate via extension pairing bearer token; network-observation batches (`POST /api/v1/network/events/batch`) authenticate with an independent network-producer token. Both deduplicate on `event_id`.
