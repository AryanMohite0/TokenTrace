# TokenTrace 2.0 — Phase 4 Completion Report

## 1. Executive Summary

Phase 4 (**Evidence Correlation & Investigation Timeline**, including **Phase 4 Corrective Hardening**) has been implemented on branch `v2-dev` without touching the preserved `v0.1.0-baseline` release archive, the parent repository (`C:\Users\ACER ASPIRE 5\.git`), `PrivacyLens`, or Chrome extension v0.1 detection behavior.

Personal Mode remains 100% independent of Python, FastAPI, Docker Desktop, Zeek, and correlation APIs.

---

## 2. Pre-Implementation Audit & Scope Principle

- **`BrowserObservation`** ([browser-exposure.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/browser-exposure.v1.schema.json)) provides `occurred_at`, `destination_origin`, `request_method`, `source_origin`, `candidate_source`, `candidate_kind`, `candidate_label`, and `match_type`. No Chrome socket tuple, host-vs-container runtime flag, or shared browser-to-Zeek request identifier exists.
- **`NetworkObservation` & `ZeekRun`** ([models.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/models.py)) provide `run_id`, `zeek_uid`, `occurred_at`, `destination_ip`, `destination_port`, `hostname`, `protocol`, `service`, `capture_scope`, and sanitized payloads.
- Because compatible DNS/IP/port/protocol/TLS/timestamp attributes cannot prove that a Windows-host Chrome exposure request caused an independently observed Zeek flow, the hardened Phase 4 engine **never manufactures `correlated`** without genuine shared identity evidence:
  - Traffic under `docker_visible_traffic` or `windows_host_outside_capture_scope` classifies Windows Chrome exposures as `outside_capture_scope` with zero linked candidate flows.
  - Compatible flows under `container_originated_traffic` classify as `insufficient_evidence` (1 flow) or `ambiguous` (2+ flows) while preserving full candidate provenance (`candidate_run_ids`, `candidate_zeek_uids`, `candidate_network_event_ids`, `candidates_truncated`, `evidence_status`).

---

## 3. Implemented Deliverables

1. **Versioned Correlation Contract (Pydantic + JSON Schema Parity):**
   - [exposure-correlation.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/exposure-correlation.v1.schema.json) & [correlation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/domain/events/correlation.py): Enforce canonical hyphenated v1–v5 UUIDs, timezone-aware UTC timestamps (rejecting naive `datetime`), explicit `evidence_status`, `candidates_truncated`, `candidate_run_ids`, strict identifier/signal validation rejecting `>64`-char tokens rather than truncating, and context-appropriate `explanation` checks (allowing `#`, `@`, `?` prose while rejecting secrets/JWT/64-hex/query URLs).
2. **Database Schema, Migrations, & Transactional Candidate Retention:**
   - [models.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/models.py), [0003_phase4_correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/migrations/versions/0003_phase4_correlations.py), & [0004_phase4_hardening.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/migrations/versions/0004_phase4_hardening.py): Added `exposure_correlations`, normalized `exposure_correlation_candidates` (`ON DELETE CASCADE`), composite `(occurred_at, event_id)` indexes, and `BEFORE DELETE` triggers on `network_observations` and `zeek_runs`.
   - [repositories.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/persistence/repositories.py) & [retention_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/retention_service.py): Filter-consistent `count()` / `count_by_outcome()`, transactional `reconcile_expired_sources()`, and zero dangling candidate IDs after 7-day retention pruning or `ZeekRun` deletion.
3. **Bounded Correlation & SQL Timeline Service:**
   - [correlation_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/correlation_service.py): Loads `ZeekRun` once, queries merged time windows with `MAX_NETWORK_ROWS_PER_WINDOW = 2000`, validates `since`/`until` (`since <= until`, max `31` days, timezone-aware UTC), and queries `/api/v1/timeline` via SQL `UNION ALL` + `LIMIT`/`OFFSET` + keyset cursor pagination without full-table `.all()` loads.
4. **Companion APIs, Middleware, Capabilities, CLI, & Minimal Timeline UI:**
   - [correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/routes/correlations.py), [origin_validation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/middleware/origin_validation.py), [app.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/app.py), [companion_status.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/companion_status.py), [main.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/cli/main.py).
   - [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js), [panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.html), [panel.css](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.css), [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js).

---

## 4. Verification Status

See [PHASE4_CORRECTIVE_HARDENING_REPORT.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PHASE4_CORRECTIVE_HARDENING_REPORT.md) for full details:
- Python `pytest`: `35 passed` (unit, API, fixture, retention, live Docker Zeek).
- Node `npm test`: `94 passed` (service worker, UI/HTML accessibility, Personal Mode independence).
- Interactive Chrome verification: `NOT RUN` (pending manual browser verification).
