# TokenTrace 2.0 — Phase 4 Corrective Hardening Report

**Branch:** `v2-dev`  
**Scope:** Corrective fixes for all confirmed Phase 4 defects identified in [PHASE4_CORRELATION_INTEGRITY_AUDIT.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PHASE4_CORRELATION_INTEGRITY_AUDIT.md). Phase 5 was not started.

---

## 1. Confirmed Defects & Root Causes Fixed

| ID | Severity | Defect & Root Cause | Resolution |
|---|---|---|---|
| **F1** | **HIGH** | Unrouted Windows Chrome `BrowserObservation` + `docker_visible_traffic` Zeek DNS+IP+443+SSL flow falsely returned `correlated` (`_evaluate_browser_observation` evaluated `docker_visible_traffic` groups without host/request provenance) | Enforced strict capture-scope boundary: `docker_visible_traffic` / `windows_host_outside_capture_scope` classify Chrome exposures as `outside_capture_scope` with 0 candidate links; even `container_originated_traffic` returns `insufficient_evidence` (1 flow) or `ambiguous` (2+ flows), never `correlated` without shared identity |
| **F2** | **HIGH** | Deleting `ZeekRun` or 7-day `NetworkObservation` retention left dangling UUIDs in `candidate_network_event_ids` and stale `"correlated"`/`"ambiguous"` verdicts with `zeek_run_id = null` | Added `exposure_correlation_candidates` table (`FK ON DELETE CASCADE`), SQLite `BEFORE DELETE` triggers on `network_observations` and `zeek_runs`, and `ExposureCorrelationRepository.reconcile_expired_sources()` inside `RetentionService.prune_expired()` setting `outcome = "network_telemetry_unavailable"`, `evidence_status = "source_expired"`, and clearing candidate IDs |
| **F3** | **MEDIUM** | Multi-run ambiguous correlations lost per-candidate `zeek_run_id` provenance (`zeek_run_id = None`), and `[:20]` UID / `[:50]` event ID caps truncated silently | Added `candidate_run_ids`, `candidates_truncated`, and `exposure_correlation_candidates` storing `(zeek_run_id, capture_scope, zeek_uid, network_observation_id)` per observation link; UI & API disclose truncation explicitly and refuse `correlated` |
| **F4** | **MEDIUM** | `build_timeline` loaded all `BrowserObservation`, `ExposureCorrelation`, and `NetworkObservation` rows via `.all()` into memory; no `since > until` or range cap | Added naive-datetime rejection, `since <= until`, `MAX_TIMELINE_RANGE_DAYS = 31`, `MAX_TIMELINE_OFFSET = 10000`, SQL `UNION ALL` + `LIMIT/OFFSET` + keyset cursor `(cursor_occurred_at, cursor_event_id)`, and selective `IN (...)` PK hydration |
| **F5** | **MEDIUM** | `correlate_observations` issued N+1 `SELECT * FROM zeek_runs` queries (up to 500x) and unbounded `NetworkObservation` window scans inside a write transaction | Prefetches `ZeekRun` once, merges time intervals, queries `NetworkObservation` with `MAX_NETWORK_ROWS_PER_WINDOW = 2000` cap outside the write commit, and writes via one compact transaction |
| **F6** | **MEDIUM** | `ExposureCorrelationRepository.count()` & `count_by_outcome()` ignored `capture_scope` and `zeek_run_id` filters | Extracted shared `_apply_filters()` used across `list_correlations()`, `count()`, and `count_by_outcome()` (matching both `zeek_run_id` and `exposure_correlation_candidates.zeek_run_id`) |
| **F7** | **LOW–MED** | Pydantic vs. JSON Schema parity gaps: naive `datetime` allowed, nil/non-v1..v5 UUIDs accepted, `v[:64]` silent truncation, `zeek_run_id` unchecked for secrets/JWTs, valid `#`/`@`/`?` rejected in `explanation` | Rejected naive `datetime`, enforced canonical v1–v5 hyphenated UUIDs identically to JSON Schema, enforced `1..64` length rejection without truncation, validated `zeek_run_id` + `candidate_run_ids` via `validate_safe_token`, and scoped `explanation` validation to reject control chars/64-hex/JWT/`Bearer`/query-URLs while allowing ordinary `#`, `@`, `?` prose |

---

## 2. Files Changed

- Contracts & Domain: [exposure-correlation.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/exposure-correlation.v1.schema.json), [correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/domain/events/correlation.py)
- Persistence & Retention: [models.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/models.py), [0004_phase4_hardening.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/migrations/versions/0004_phase4_hardening.py), [repositories.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/repositories.py), [retention_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/retention_service.py)
- Service & API: [correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py), [correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/routes/correlations.py)
- Extension UI: [panel.css](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.css), [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js)
- Tests & Docs: [test_correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/tests/test_correlation.py), [companion.test.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/companion.test.mjs), [PHASE4_COMPLETION_REPORT.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PHASE4_COMPLETION_REPORT.md), [PHASE4_CORRECTIVE_HARDENING_REPORT.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PHASE4_CORRECTIVE_HARDENING_REPORT.md)

---

## 3. Corrected Capture-Scope & Evidence Semantics

1. **`docker_visible_traffic` / `windows_host_outside_capture_scope`:** Windows Chrome lacks container-routing/request-identity provenance (`BrowserObservation` does not record sockets, proxy tags, or container IDs). Browser exposures evaluated against Docker `eth0` runs classify strictly as `outside_capture_scope` with zero linked Zeek candidates; Zeek observations remain independent unlinked events on `/api/v1/timeline`.
2. **`container_originated_traffic` / `unknown_capture_scope`:**
   - Matching destination host (`http.hostname`, `ssl.server_name`, temporal `dns.log` IP resolution `<= conn_ts + 2s` with `NOERROR`, or IP literal), `conn.log` destination port + `tcp`, scheme/HTTP method consistency, and `±window` identifies *compatible* network flows (`insufficient_evidence` for 1 flow; `ambiguous` for 2+ flows or capped windows).
   - Hostname-only or DNS-only matches without `conn.log` return `insufficient_evidence`.
   - Same-host contradicted flows or unrelated destinations return `uncorrelated`.
   - Zero observations in window return `network_telemetry_unavailable`.
   - `correlated` is unreachable in the current Phase 4 data model because no source provides shared browser-to-Zeek request/socket identity.

---

## 4. Candidate Retention, Query Bounds, & Indexes

- **Retention & Deletion:** `exposure_correlation_candidates` enforces `ON DELETE CASCADE` on `correlation_id`, `zeek_run_id`, and `network_observation_id`. `BEFORE DELETE` SQLite triggers (`trg_network_observations_before_delete`, `trg_zeek_runs_before_delete`) plus `ExposureCorrelationRepository.reconcile_expired_sources()` inside `RetentionService.prune_expired()` transactionally and idempotently transition affected correlations to `outcome = "network_telemetry_unavailable"`, `evidence_status = "source_expired"`, clear `candidate_run_ids`/`candidate_zeek_uids`/`candidate_network_event_ids`/`candidate_count`, and remove orphaned candidate rows.
- **Candidate Limits:** `MAX_CANDIDATE_RUN_IDS = 20`, `MAX_CANDIDATE_ZEEK_UIDS = 20`, `MAX_CANDIDATE_NETWORK_EVENT_IDS = 50`. Total candidate flow count stays in `candidate_count` and overflow sets `candidates_truncated = True`.
- **Query Bounds & Indexes:** Added `ix_browser_observations_occurred_at_event_id`, `ix_network_observations_occurred_at_event_id`, `ix_exposure_correlations_evidence_status`, `ix_ecc_correlation_id`, `ix_ecc_zeek_run_id`, and `ix_ecc_network_obs_id`. Timeline pagination enforces `limit <= 200`, `offset <= 10000`, `since <= until`, max `31`-day window, timezone-aware timestamps, and keyset cursor continuation via `next_cursor`.

---

## 5. Exact Verification Results

1. **Unit, Schema, Retention, API Security & Contract Tests (`pytest -v`):** **PASS** (`35 passed` total across all companion tests):
   - Contract parity & sanitization (`test_m_n_o_p_contract_parity_prose_punctuation_and_zero_leak`) — PASS
   - Capture-scope & evidence honesty (`test_a_windows_chrome_plus_docker_dns_ssl_never_correlates`, `test_b_same_scenario_with_container_originated_traffic_never_correlates`, `test_c_d_compatible_attributes_and_missing_shared_identity_never_manufacture_correlated`) — PASS
   - Multi-run ambiguity, DB restart, overflow & retention (`test_e_multi_run_ambiguous_preserves_provenance_restarts_and_idempotency`, `test_f_candidate_overflow_is_explicit_and_never_correlates`, `test_g_h_i_deletion_and_retention_pruning_expire_verdicts_without_dangling_refs`) — PASS
   - Timeline bounds, keyset pagination & filtered counts (`test_j_k_timeline_bounds_pagination_and_filtered_counts`) — PASS
   - Phase 1–3 API security, idempotency, parser & DB tests — PASS
2. **Fixture, Migration & CLI Tests (within `pytest -v`):** **PASS**
   - `test_l_bounded_query_execution_large_fixture_and_query_plans` (60 browser + 2,150 network observations, verified `zeek_runs` queried `1` time and `EXPLAIN QUERY PLAN` uses `USING INDEX` / `USING COVERING INDEX`) — PASS
   - `test_r_migration_roundtrip_rollback_and_cli` (Alembic `upgrade head` -> `downgrade 0003_phase4_correlations` -> `upgrade head`, commit rollback, CLI `correlate run` & `correlate list`) — PASS
3. **Mocked Integration, Worker & Extension UI Tests (`npm test`):** **PASS** (`94 passed, 0 failed`)
   - Extension service-worker restart/outbox/pairing/sensor/correlation messaging & Personal Mode independence (`companion.test.mjs`, `panel.test.mjs`, `manifest.test.mjs`, etc.) — PASS
4. **Live Docker Desktop + Pinned Zeek `9.0.2` Tests (`pytest -v`):** **PASS**
   - `test_a_b_live_docker_and_pinned_zeek_version` & `test_c_d_e_f_p_live_docker_zeek_capture_and_scope_honesty` — PASS
5. **Static Syntax, Schema & Preservation Checks:** **PASS**
   - `compileall` clean, `node --check` passed on 18 `.js`/`.mjs` files, all JSON schemas & `manifest.json` valid, `TokenTrace-0.1.0.zip` SHA-256 unchanged (`72BF3E4D48694D184F1322C731CF4DE17EF5FE745D93E8351678952CDEAA7BB3`), `PrivacyLens` git status clean.
6. **Interactive Chrome Verification:** **NOT RUN**
   - Live Chrome extension side-panel reload, interactive pairing, and timeline clicks in Chrome UI remain pending manual execution.

---

## 6. Remaining Limitations

- Phase 4 remains intentionally unable to produce `"correlated"` until Phase 5 (Exposure Replay Lab) or explicit container-routed / shared-identifier provenance establishes that a browser exposure request genuinely generated an observed network flow.
- Interactive live Chrome UI testing was not executed automatically.

