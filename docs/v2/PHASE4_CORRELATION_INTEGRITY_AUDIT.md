# TokenTrace 2.0 — Phase 4 Correlation Integrity Audit

**Audit Type:** Read-only code, contract, persistence, API, and empirical verification audit  
**Scope:** Phase 4 correlation engine (`correlation_service.py`, `correlation.py`, `exposure-correlation.v1.schema.json`, `models.py`, `repositories.py`, `0003_phase4_correlations.py`, `correlations.py`, `origin_validation.py`, `retention_service.py`, `runner.py`)  
**Policy:** Zero modifications made to source code, database migrations, contracts, or UI.

---

## Executive Summary

The Phase 4 engine successfully prevents several baseline false-correlation modes (hostname-only matches without `conn.log` yield `insufficient_evidence`, unrelated hosts in time proximity yield `outside_capture_scope` or `uncorrelated`, contradicted methods/ports yield `uncorrelated`, multi-candidate groups yield `ambiguous`, and missing telemetry yields `network_telemetry_unavailable`).

**However, this audit identified two HIGH-severity integrity bugs and several MEDIUM/LOW design & contract gaps:**

| Severity | Finding | Primary Impact |
|---|---|---|
| **HIGH** | Unrouted Windows Chrome + `docker_visible_traffic` DNS+IP connection falsely returns `correlated` | Violates capture-scope boundary; produces false cross-layer correlation across disjoint interfaces |
| **HIGH** | Deleting/pruning `ZeekRun` or 7-day `NetworkObservation` rows leaves dangling IDs and broken provenance in `exposure_correlations` | Stale `"correlated"` / `"ambiguous"` verdicts with `zeek_run_id = null` and empty `linked_network_observations` |
| **MEDIUM** | Multi-run `ambiguous` correlations drop per-candidate `run_id` provenance (`zeek_run_id = null`) and truncate >20 UIDs / >50 event IDs | Incomplete audit trail across runs/bursts |
| **MEDIUM** | `build_timeline` performs full-table `.all()` loads (`BrowserObservation`, `ExposureCorrelation`, `NetworkObservation`) into memory | Unbounded memory/CPU scaling under 250k+ Zeek observations |
| **MEDIUM** | `correlate_observations` runs an N+1 `ZeekRun` query + unbounded `NetworkObservation` window queries inside one SQLite write transaction | Up to 500x repeated `zeek_runs` scans and SQLite write-lock contention |
| **MEDIUM** | `ExposureCorrelationRepository.count()` ignores `capture_scope` and `zeek_run_id` filters | `GET /api/v1/correlations` returns wrong `total` for filtered queries |
| **LOW** | Pydantic vs. JSON Schema divergences (non-v1..v5 UUIDs accepted, silent `[:64]` truncation, naive `datetime` accepted, `zeek_run_id` unvalidated, `#`/`@`/`?` rejected in valid `explanation` prose) | Schema/runtime edge mismatches and brittle prose validation |

---

## 1. Critical Capture-Scope Audit

### Empirical Verification Result: **FAIL (False `correlated` Verdict Confirmed)**

A read-only in-memory/temporary-SQLite verification script was executed directly against `CorrelationService` ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py)) with:
- A `BrowserObservation` originating from ordinary Windows Chrome (`destination_origin = "https://winchrome-target.example"`, `occurred_at = 2026-12-06T12:00:00.000Z`, `request_method = "POST"`).
- A `ZeekRun` (`capture_mode = "docker_eth0"`, `capture_scope = "docker_visible_traffic"`).
- A `NetworkDnsEvent` (`dns.log`: `query_name = "winchrome-target.example"`, `answers = ["198.51.100.42"]`, `occurred_at = 2026-12-06T11:59:59.000Z`).
- A `NetworkConnectionEvent` (`conn.log`: `destination_ip = "198.51.100.42"`, `destination_port = 443`, `protocol = "tcp"`, `service = "ssl"`, `occurred_at = 2026-12-06T12:00:01.000Z`, without requiring `ssl.log`).

**Observed Output (`SCENARIO_1_RESULT`):**
- `outcome`: **`"correlated"`** (incorrect; should NOT be `"correlated"`)
- `capture_scope`: `"docker_visible_traffic"`
- `matched_signals`: `["destination_host:dns_resolved_ip", "destination_port", "transport_protocol", "protocol_scheme:tls", "time_window"]`
- `candidate_zeek_uids`: `["Cconnwin1"]`
- `candidate_network_event_ids`: `["<conn_event_id>"]` (also omits the corroborating DNS event ID)

### Exact Capture-Scope Enforcement Analysis (and Failure Mode)

Capture scope is currently enforced as follows:
1. `BrowserObservation` ([models.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/models.py#L15-L38)) contains **no** capture-scope, host-vs-container runtime, or proxy routing field.
2. `ZeekRunnerService.start_run()` ([runner.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/zeek/runner.py#L135)) unconditionally stamps every real Docker capture run with `capture_scope = "docker_visible_traffic"` (even when `capture_mode = "controlled_test"`).
3. In `CorrelationService._evaluate_browser_observation()` ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py#L494-L495)):
   - Only candidate groups with `capture_scope == "windows_host_outside_capture_scope"` are skipped.
   - Groups with `capture_scope == "docker_visible_traffic"` are evaluated identically to `container_originated_traffic`.
4. Only when **zero** `strong_matches`, `partial_candidates`, `contradicted_same_host`, and `standalone_dns_host_matches` exist do lines 669–699 return `outside_capture_scope` for `"docker_visible_traffic"`.

**Why this fails:** Because Docker Desktop Zeek (`docker_eth0`) observes container-routed traffic (`docker_visible_traffic`) rather than ordinary Windows-host Chrome traffic, any Docker-side DNS query + TCP `443` connection to the same destination host/IP within `±10s` (e.g., from another container, local probe, or background service) satisfies all 5 matching checks and is **falsely declared `correlated`** with the Windows Chrome exposure event. Additionally, `dns_answers_by_run` ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py#L455-L464)) indexes `answers` without requiring `dns.occurred_at <= conn.occurred_at` or `response_code == "NOERROR"`.

---

## 2. Evidence Requirements Audit

Every field used by `_parse_destination_origin`, `_evaluate_browser_observation`, and `_evaluate_group` ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py#L68-L855)) is cataloged below:

| Field / Signal | Source | Independently Available? | What It Proves | What It Does **Not** Prove |
|---|---|---|---|---|
| `destination_origin` (parsed to `scheme`, `dest_host`, `dest_port`) | `BrowserObservation` | Yes (from Chrome `webRequest` exact origin; defaults port `80`/`443`) | Target HTTP/HTTPS origin (`scheme`, host, port) of the browser exposure | Does not identify client IP, client port, DNS answer used, or whether traffic entered Docker `eth0` |
| `occurred_at` (`±10s` default window) | `BrowserObservation` & `NetworkObservation` | Yes (two independent clocks: Windows host vs. Docker container Zeek) | Temporal proximity within configured `[t - W, t + W]` | Same-request identity, causality, or keep-alive connection reuse across windows |
| `http.hostname` | `NetworkObservation` (`http.log`) | Conditional (cleartext HTTP only; unencrypted `Host` header) | Cleartext HTTP request targeted `hostname` inside Zeek's capture interface | That Windows Chrome sent that specific request (unless traffic was proven in-scope) |
| `ssl.server_name` | `NetworkObservation` (`ssl.log`) | Conditional (TLS ClientHello with unencrypted SNI; absent if ECH/resumed without SNI) | TLS handshake advertised SNI `server_name` inside Zeek's capture interface | That Chrome's specific exposure request used that handshake (tabs/fetch/keep-alive reuse) |
| `dns.query_name` + `dns.answers` joined to `conn.destination_ip` | `NetworkObservation` (`dns.log` + `conn.log`) | Conditional (`dns.log` only if DNS transited Zeek's interface in window) | Something in Zeek's view resolved `query_name` to an IP and connected to that IP | That the browser used that DNS record, or same-host virtual hosting across origins sharing an IP |
| `conn.destination_ip` (IP literal) | `NetworkObservation` (`conn.log`) | Yes (for `conn.log` flows) | Flow connected to numeric IP matching `dest_host` | Client application identity or single-request identity |
| `conn.destination_port` & `conn.protocol == "tcp"` | `NetworkObservation` (`conn.log`) | Yes (when `conn.log` is emitted) | Layer-4 TCP transport and port match parsed origin port | Application-layer request equality (`GET`/`POST`, path, headers) or QUIC/HTTP3 (`udp/443`) compatibility |
| `conn.service` / `http.log` / `ssl.log` presence | `NetworkObservation` | Conditional (depends on Zeek protocol analyzers) | Protocol family aligns with `http` vs. `https` scheme (`tls` vs. cleartext `http`) | Does not prevent `conn.service == "ssl"` from satisfying `protocol_scheme:tls` without TLS SNI |
| `request_method` vs. `http.http_method` | `BrowserObservation` + `NetworkObservation` (`http.log`) | Partial (`http.log` absent on HTTPS; browser `"OTHER"` bypasses check) | Cleartext HTTP method agrees (`GET`–`OPTIONS`); contradictions mark `uncorrelated` | Unverifiable for `https://` requests (encrypted) or `"OTHER"` methods |
| `ZeekRun.capture_scope` / `NetworkObservation.capture_scope` | `ZeekRun` / `NetworkObservation` | Network-side only (missing on `BrowserObservation`) | Whether Zeek telemetry represents Docker `eth0` or `container_originated_traffic` | Whether Chrome itself ran inside or routed through the Zeek capture boundary |

### Collective Proof Assessment

- **Hostname equality + DNS IP corroboration + port/service + timestamp proximity ARE currently mistaken for `correlated`:**
  1. Across `docker_visible_traffic`, `dns.log` IP resolution + `conn.log` `(destination_ip, destination_port, protocol="tcp", service="ssl")` + `±10s` passes `strong_match` (`len(matched_signals) == 5 >= 3`) even when `ssl.log` has no SNI and even when the browser event came from unrouted Windows Chrome.
  2. Hostname-only (`http.log` or `ssl.log` without `conn.log`) and DNS-only matches **do** correctly refuse `correlated` and return `insufficient_evidence`. Time-proximity-only with mismatched host **does** correctly refuse `correlated`.
  3. For HTTPS (`scheme == "https"`), HTTP/3 over QUIC (`udp/443`) triggers `transport_protocol_mismatch` -> `uncorrelated`, and keep-alive TLS sessions established earlier than `browser_ts - window` miss `conn.log`/`ssl.log` and degrade to `network_telemetry_unavailable` / `outside_capture_scope`.

---

## 3. Ambiguous Candidate Persistence Audit

Verified via [models.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/models.py#L81-L163), [repositories.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/repositories.py#L396-L503), [retention_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/retention_service.py#L54-L90), and empirical SQLite probes:

1. **Candidate Observation ID Retention — Partial (Bounded/Truncated + Missing DNS IDs):**
   - Multiple `zeek_uid` groups are preserved in `candidate_zeek_uids` and `candidate_network_event_ids` up to hard slices of `[:20]` UIDs and `[:50]` UUIDs ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py#L543-L548)). If `candidate_count > 20` or total linked records `> 50`, extra candidates are truncated without setting a truncation flag.
   - When `destination_host:dns_resolved_ip` matches, the corroborating `dns.log` `event_id` is omitted from `candidate_network_event_ids`.
2. **Candidate Run IDs and Provenance Retention — Gap on Multi-Run Ambiguity:**
   - `ExposureCorrelation.zeek_run_id` is a single scalar column. In `correlation_service.py` line 554, when ambiguous candidates span multiple runs (`run-A`, `run-B`), `zeek_run_id` is persisted as `NULL` (`MULTI_RUN_AMBIGUOUS_LIST` observed `"zeek_run_id": null` alongside `["Ca1", "Cb1"]`), losing per-candidate run provenance.
3. **Deleting a Zeek Run Leaves Misleading Dangling References — FAIL (`HIGH`):**
   - `NetworkObservation.run_id` enforces `ondelete="CASCADE"`, whereas `ExposureCorrelation.zeek_run_id` enforces `ondelete="SET NULL"`, and `candidate_network_event_ids` / `candidate_zeek_uids` are unvalidated JSON text columns.
   - Confirmed empirically (`AFTER_RUN_DELETE_CORR`, `AFTER_RUN_DELETE_TL`): deleting `run-docker-scope` cascade-deleted the `NetworkObservation`, nulled `zeek_run_id`, and left `ExposureCorrelation` reporting `outcome="correlated"`, `candidate_count=1`, and a dangling UUID in `candidate_network_event_ids`, while `/api/v1/timeline` returned `"linked_network_observations": []`.
   - **Natural trigger via Retention Policy:** `RetentionService` ([retention_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/retention_service.py#L25-L27)) prunes `network_observations` at **7 days** while retaining `browser_observations` (and `exposure_correlations` via `CASCADE`) for **30 days**, creating dangling references routinely after day 7.
4. **Database Restart Survival — PASS:**
   - Confirmed via `engine.dispose()` + fresh engine/session initialization (`MULTI_RUN_AMBIGUOUS_LIST`): all ambiguous fields survive SQLite restarts intact.
5. **Repeated Run Idempotency — PASS (Existing Coverage: `test_h_idempotent_rerun_and_rollback_safety`):**
   - `ExposureCorrelationRepository.upsert_correlation` uses `ON CONFLICT(browser_event_id) DO UPDATE` excluding `correlation_id`, preserving row count `1` and stable `correlation_id`. Note: if telemetry was pruned after 7 days and correlation is re-executed later, the preserved outcome will overwrite from `correlated`/`ambiguous` to `network_telemetry_unavailable`.

---

## 4. Timeline and API Limits Audit

Inspected [correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/routes/correlations.py), [correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py), [origin_validation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/middleware/origin_validation.py), and [0003_phase4_correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/migrations/versions/0003_phase4_correlations.py):

1. **Maximum Result Counts:**
   - `GET /api/v1/timeline`: `limit` clamped to `1..200` (default `50`).
   - `GET /api/v1/correlations`: `limit` clamped to `1..200` (default `50`).
   - `POST /api/v1/correlations/run`: `limit` clamped to `1..500` (default `200`); `time_window_seconds` clamped to `1..300` (default `10`).
2. **Date-Range Restrictions:**
   - `since` and `until` (`datetime | None`) exist only on `GET /api/v1/timeline`.
   - **Gaps:** No check enforces `since <= until`, no maximum span cap exists, naive query `datetime` values are coerced to UTC via `_ensure_utc`, and filtering by `since`/`until` can exclude linked `NetworkObservation` rows from `net_by_id`, causing `linked_network_observations` to silently omit linked items.
3. **Pagination:**
   - `limit` + `offset >= 0` supported on both `/api/v1/timeline` and `/api/v1/correlations`.
   - **Bug (`total` mismatch):** `CorrelationService.list_correlations()` calls `ExposureCorrelationRepository.count(session, outcome=outcome)`, omitting `capture_scope` and `zeek_run_id`. Empirical probe `MULTI_RUN_AMBIGUOUS_LIST` confirmed `total_reported: 2` when only `1` item matched `capture_scope="container_originated_traffic"`.
   - Offset-based pagination on `/api/v1/timeline` is also susceptible to item drift during live ingestion.
4. **Query Performance and Indexes:**
   - Indexes exist on `browser_observations(occurred_at, ingested_at, source_origin)`, `network_observations(run_id, event_type, zeek_uid, hostname, occurred_at, ingested_at)`, and `exposure_correlations(browser_event_id UNIQUE, outcome, capture_scope, zeek_run_id, evaluated_at)`.
   - **Bottleneck (`MEDIUM`):** `build_timeline` ([correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py#L255-L332)) executes unbounded `.all()` queries across all 3 tables in SQL, constructs full entry lists in Python, sorts in Python, and only applies `offset`/`limit` afterward. Because a single Zeek run allows up to 250,000 `network_observations`, `GET /api/v1/timeline` loads the entire database per request.
5. **Authentication and Authorization — PASS:**
   - All 3 routes are in `EXTENSION_ONLY_PATHS` ([origin_validation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/middleware/origin_validation.py#L22-L24)) and require `Depends(require_authenticated_session)`, exact `Host: 127.0.0.1:<port>`, exact `Origin: chrome-extension://<id>`, `X-TokenTrace-Client: tokentrace-extension/...`, and `256 KiB` body limits. (`test_j_and_k_api_security_filters_and_timeline_view` verifies 401/403 paths.)
   - Minor dead-code observation: `OutcomeFilterLiteral` in `correlations.py` lines 18–25 is unused (route uses `CorrelationOutcome`).
6. **Can Correlation Trigger Unbounded DB Work? — Partially Mitigated Row Count, High Amplification (`MEDIUM`):**
   - Evaluating at most 500 `BrowserObservation` rows bounds iteration count, **but**:
     - `_load_runs_by_id(session)` executes `SELECT * FROM zeek_runs` inside the per-observation loop (up to **500 repeated full-table queries** per request).
     - `SELECT * FROM network_observations WHERE occurred_at BETWEEN t_min AND t_max` has **no SQL `LIMIT`**, so a `±300s` window over a dense burst (up to 250,000 observations) can load `500 × N` rows inside a single write transaction.

---

## 5. Contract and Validation Review

Reviewed [correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/domain/events/correlation.py), [exposure-correlation.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/exposure-correlation.v1.schema.json), [correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/routes/correlations.py), [correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py), and [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js):

1. **Pydantic vs. JSON Schema Parity (`LOW`–`MEDIUM`):**
   - Empirical probe (`PYDANTIC_ACCEPTED_EDGE_UUID_AND_NAIVE_AND_JWT_RUNID` vs. `SCHEMA_REJECTED_EDGE`) confirmed:
     - `ExposureCorrelationEvent` allows non-v1..v5 UUIDs (`00000000-0000-0000-0000-000000000000`), unhyphenated 32-hex strings, and `urn:uuid:...`, whereas JSON Schema strictly enforces hyphenated v1–v5 UUID regexes.
     - `CorrelationProvenance.check_list_items` silently truncates strings (`v[:64]`) instead of rejecting values exceeding JSON Schema's `maxLength: 64`.
     - HTTP responses (`POST /api/v1/correlations/run`, `GET /api/v1/correlations`) return custom flat summary dicts omitting `producer` and un-nesting `provenance`, rather than returning the nested `exposure-correlation.v1.schema.json` event structure directly.
2. **UTC Timestamp Handling (`LOW`):**
   - String `evaluated_at` requires `UTC_ISO_RE` (`...Z`), matching JSON Schema.
   - However, unlike `network_observation.py` (which rejects naive `datetime`), `ExposureCorrelationEvent.check_utc_iso` silently attaches `timezone.utc` to naive Python `datetime` inputs. `build_timeline` `since`/`until` similarly coerces naive query datetimes to UTC.
3. **UUID Validation (`LOW`):**
   - `ExposureCorrelationEvent` delegates to `pydantic.UUID` (accepting v0/v6/v7/v8 and non-canonical forms); `CorrelationRunRequest.check_uuid` enforces 36 chars via `Field` + `UUID(value)` (still accepts nil/v0/v6–v8 UUIDs).
4. **Forbidden-Pattern Checks & Scope (`MEDIUM`):**
   - `_ensure_safe_text` ([correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/domain/events/correlation.py#L25-L30)) checks `CONTROL_CHAR_RE`, `?`, `#`, `@`, and `HEX_64_RE` (`[a-f0-9]{64}`) on `matched_signals`, `unavailable_fields`, `contradictions`, `candidate_zeek_uids`, and `explanation`.
   - **Gaps:** `zeek_run_id` is **not** checked by `_ensure_safe_text`, and `JWT_LIKE_RE` is **not** checked anywhere in `correlation.py` (confirmed empirically by passing an `eyJ...` JWT string in `zeek_run_id`).
5. **Accidental Rejection of Valid Explanatory Text (`LOW`):**
   - Confirmed empirically (`HASH_IN_EXPLANATION_REJECTED`): passing `"Step #1 matched"` in `CorrelationProvenance.explanation` raises `ValidationError` because `#`, `@`, and `?` are banned from `explanation`. Any future diagnostic text containing `#` (e.g., `"rule #1"`), `@` (e.g., `"Zeek@9.0.2"`), `?`, or a coincidental 64-hex string would crash `correlate_observations()`.
6. **Sensitive Information Exposure in Provenance or Timeline Responses (`LOW` residual risk):**
   - Under normal Phase 1–3 ingestion, raw credentials, HMAC fingerprints, cookies, HTTP bodies, and query-string URLs never enter SQLite columns read by `CorrelationService` or `build_timeline` (`sanitized_payload` JSON is never echoed verbatim in `/api/v1/timeline` or `/api/v1/correlations`), and [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js) renders timeline text via `textContent` without `innerHTML`.
   - Residual risk: `build_timeline` and `list_correlations` trust persisted SQLite columns on read without re-applying redaction/JWT/64-hex assertions, and `zeek_run_id` lacks `_ensure_safe_text` validation.

---

## 6. Relevant Existing Test Coverage Observed

- [companion/tests/test_correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/tests/test_correlation.py):
  - `test_a_and_g_deterministic_correlation_groups_same_uid_and_preserves_scope`
  - `test_b_hostname_only_without_conn_corroboration_is_insufficient_evidence`
  - `test_c_time_proximity_only_and_contradictions_never_correlate`
  - `test_d_ambiguous_multi_candidate_preserves_all_candidates`
  - `test_e_no_network_telemetry_is_network_telemetry_unavailable`
  - `test_f_windows_chrome_never_forced_to_match_unrelated_docker_traffic` (only tests unrelated hostname `registry-1.docker.io`, leaving the same-host DNS+conn scenario tested in Section 1 uncovered)
  - `test_h_idempotent_rerun_and_rollback_safety`
  - `test_i_zero_leak_and_schema_parity`
  - `test_j_and_k_api_security_filters_and_timeline_view`
  - `test_l_cli_correlate_run_and_list`
- [tests/companion.test.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/companion.test.mjs): `TT_RUN_CORRELATION`, `TT_GET_TIMELINE`, and Developer Mode opt-in enforcement.

---

## 7. Unresolved Risks Requiring Follow-Up Authorization

1. **Capture-scope provenance missing on `BrowserObservation` & over-permissive `docker_visible_traffic` matching:** Requires explicit policy decision (e.g., disallowing `"correlated"` when `run.capture_scope == "docker_visible_traffic"` unless browser-origin provenance confirms in-scope routing such as Phase 5 Exposure Replay Lab / containerized browser / explicit opt-in test flag, or separating `"docker_visible_traffic"` vs. `"container_originated_traffic"` matching semantics).
2. **Dangling references after 7-day `NetworkObservation` retention / `ZeekRun` deletion:** Requires either denormalizing safe summary snapshots or updating correlation status / cascading cleanup (`network_telemetry_pruned` or cascade behavior) so timelines do not display broken `"correlated"` links.
3. **Timeline / correlation query bounding & N+1 removal:** Needs SQL-level `LIMIT`/keyset pagination on `build_timeline`, moving `_load_runs_by_id` outside the per-event loop, bounding `NetworkObservation` window queries, and passing `capture_scope` + `zeek_run_id` into `ExposureCorrelationRepository.count()`.
4. **Schema & validator tightening:** Align UUID v1–v5 validation, naive `datetime` rejection, `zeek_run_id` / `JWT_LIKE_RE` validation, `maxLength: 64` rejection (instead of silent slicing), and relaxation of `#`/`@`/`?` in human-readable `explanation` prose.

