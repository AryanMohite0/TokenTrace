# TokenTrace 2.0 — Phase 5 Completion Report

## 1. Revised Scope & Topology Findings

Phase 5 (**Exposure Replay Lab**) was executed on branch `v2-dev` in two strictly independent replay tracks after the mandatory live topology proof established an architectural boundary on Windows 11 + Docker Desktop (`29.9.2`):

- **Live Topology Proof Outcome:** Launching a disposable loopback-bound Docker HTTP receiver (`127.0.0.1:4199`, labeled `tokentrace.managed=true`) and issuing a live Windows Chrome request (`http://127.0.0.1:4199/__tokentrace_lab/b816a5f6-366f-418e-8061-f4d63ef19369/91ff3b0f-7d7a-4c8d-ac08-7535ca0ff960/sink`, HTTP `200`) while running `ZeekRunnerService` (`--network host`, `interface="eth0"`, `run-1514b25cffd4`) confirmed that Docker Desktop forwards `-p 127.0.0.1:<port>` traffic directly through Windows/WSL2 loopback bridging without crossing `eth0`. Zero lines in Zeek's logs matched `4199`, `__tokentrace_lab`, or `91ff3b0f-7d7a-4c8d-ac08-7535ca0ff960`.
- **Authorized Architectural Stance:** Phase 3 capture rules (`ALLOWED_CAPTURE_INTERFACES = ("eth0",)`), Phase 4 conservative correlation rules, and cached pinned Zeek `9.0.2` (`zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`) remain completely preserved.
- **Deferred Work:** Verified end-to-end cross-source browser-to-Zeek request correlation remains explicitly deferred until an authorized shared capture boundary or containerized/proxied telemetry path is introduced in a future phase. A shared `lab_session_id` groups session diagnostics cleanly and **never** produces `outcome = "correlated"`.

---

## 2. Two-Track Architecture Implemented

### Track A — Loopback Browser Exposure Replay Lab
- Extended [demo/server.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/demo/server.mjs) (`127.0.0.1:4173` victim & `127.0.0.1:4174` metadata-only receiver):
  - Preserved `DEMO_DUMMY_TOKEN` synthetic canary and all P1–P5, P8–P9 buttons cleanly.
  - Added Base64 (`#leakBase64`), URL path segment (`#leakPath` using Base64URL canonical token representation), preflighted CORS (`#leakCors` sending `OPTIONS` + `POST` with `X-TokenTrace-Replay: track-a` and exact `victimOrigin` CORS enforcement), Query (`#leakQuery`), JSON body (`#leakJson`), Form body (`#leakEncoded`), and `#runTrackAReplay` convenience trigger with a display-only `labSessionId`.
  - Redacted `/collect/<segment>` paths in receiver console logs (`[demo receiver] GET /collect/[redacted-segment]`) alongside body and query exclusion.

### Track B — Independent Docker/Zeek Replay
- Added [replay_lab_service.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/application/replay_lab_service.py):
  - `ReplayLabService` reuses `ZeekRunnerService` (`eth0`, `capture_mode="controlled_test"`), cached `PINNED_ZEEK_IMAGE` (`--pull=never`), `TOKENTRACE_CONTAINER_LABEL` (`tokentrace.managed=true`), and `tokentrace-zeek-lab-replay-*` container namespacing (`remove_tokentrace_container` safe cleanup).
  - Executes deterministic Docker-originated HTTP GET/POST & DNS requests (`http://example.com/`, handling `HTTPError` cleanly as valid wire responses), waits for Zeek flush, stops the sensor with `prune_raw_logs=True`, ingests normalized `NetworkObservation` records into SQLite, and stores sanitized session state in existing `CompanionMetadata` (`last_lab_session`).
  - Reuses existing `BrowserObservation`, `ZeekRun`, `NetworkObservation`, and `ExposureCorrelation` tables — zero new database tables, migrations, or unrequested event schemas added.

### Investigation Timeline, APIs, CLI & Developer Mode UI
- Extended `GET /api/v1/timeline` in [correlations.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/routes/correlations.py) with an additive `lab_investigation` summary (`lab_session`, `sensor_status`, `evidence_availability`, `lingering_containers`, `cross_source_correlation_verified: false`).
- Added authenticated `/api/v1/lab/status`, `/api/v1/lab/session`, `/api/v1/lab/replay-docker`, and `/api/v1/lab/cleanup` routes gated by [origin_validation.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/api/middleware/origin_validation.py) and `require_authenticated_session`.
- Added CLI subcommands `tokentrace lab status`, `tokentrace lab replay-docker`, and `tokentrace lab cleanup` in [main.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/cli/main.py).
- Added `TT_GET_LAB_STATUS`, `TT_START_LAB_SESSION`, `TT_RUN_DOCKER_REPLAY`, and `TT_CLEANUP_LAB` in [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js), and compact `#labSummaryBox` controls inside Developer Mode `#timelineBlock` ([panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.html), [panel.css](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.css), [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js)) while leaving Personal Mode 100% standalone.

---

## 3. Files Created and Modified

- **Added:**
  - `companion/src/tokentrace/application/replay_lab_service.py`
  - `companion/tests/test_replay_lab.py`
  - `docs/v2/PHASE5_COMPLETION_REPORT.md`
- **Modified:**
  - `demo/server.mjs`
  - `companion/src/tokentrace/api/app.py`
  - `companion/src/tokentrace/api/middleware/origin_validation.py`
  - `companion/src/tokentrace/api/routes/correlations.py`
  - `companion/src/tokentrace/cli/main.py`
  - `background/service-worker.js`
  - `ui/panel.html`, `ui/panel.css`, `ui/panel.js`
  - `tests/validation.test.mjs`, `tests/companion.test.mjs`
  - `docs/v2/IMPLEMENTATION_ROADMAP.md`

---

## 4. Verification Breakdown (Post-Final-Edit)

1. **Python Companion Suite (`pytest -v`):** **PASS** (`38 passed, 1 warning`)
   - **Unit / Mocked API / Failure Cleanup & Restart:** `test_lab_session_api_security_validation_and_session_honesty`, `test_lab_cleanup_on_failure_and_persistence_across_restart` (verifies `401`/`403`/`422` gates, session grouping never yields `correlated`, cleanup on failure, and restart persistence).
   - **Live Docker Desktop + Zeek `9.0.2` Track B & CLI:** `test_live_docker_track_b_replay_cli_and_zero_leak_cleanup` (verifies real container-originated HTTP traffic on `eth0` -> `ZeekRunnerService` -> SQLite `network.connection.observed` & `network.http.observed` for `example.com` -> raw log pruning -> `tokentrace lab status` & `lab cleanup` -> zero lingering `tokentrace.managed=true` containers) + Phase 3 `test_c_d_e_f_p_live_docker_zeek_capture_and_scope_honesty`.
   - **Phase 1–4 Regression Tests:** All 35 Phase 1–4 correlation, database migration, retention, parser, security, and Uvicorn lifecycle tests pass.
2. **JavaScript & Extension Suite (`npm test`):** **PASS** (`95 passed, 0 failed`)
   - **Track A Extension & Demo Server Tests:** `Phase 5 Revised Track A: Base64, URL path, and preflighted CORS scenarios detect canary without leaking into logs` verifies CORS `OPTIONS` preflight (0 alerts) vs Base64, Path segment, and CORS `POST` alerts without leaking raw token, Base64, Base64URL, or 64-hex hashes.
   - **Service-Worker & UI Isolation:** `companion.test.mjs` verifies `TT_RUN_DOCKER_REPLAY` / lab session transport & Developer Mode gating; `panel.test.mjs` & `release.test.mjs` confirm Personal Mode independence, `type="button"`, zero `innerHTML`, and preserved `TokenTrace-0.1.0.zip` SHA-256.
3. **Live Windows Chrome Verification (Track A Demo Execution via Chrome DevTools):** **PASS (Demo Page)**
   - Chrome (`pageId 10`) loaded `http://127.0.0.1:4273/`, clicked **Run Track A replay sequence**, observed `"Track A replay sequence completed (6 exposure scenarios; session ed6b9c47-ebca-4471-8b79-9bc3ee8e611c)."`, `0` console errors, `9/9` HTTP responses (`200`/`204`), and receiver logs confirmed `/collect/[redacted-segment]` redaction with zero leaked secrets.
4. **Live Chrome Side-Panel Interactive Extension Testing:** **NOT RUN**
   - Manual clicking inside the unpacked Chrome extension side panel after pairing with a live desktop `tokentrace companion start` daemon was not executed in interactive Chrome UI.

---

## 5. Known Limitations & Cleanup Verification

- **Cross-source correlation:** Intentionally deferred; Track A (Windows Chrome loopback) and Track B (Docker `eth0`) remain separate evidence streams in the Developer Mode timeline.
- **Container & Server Cleanup:** Verified zero containers matching `tokentrace.managed=true` and temporary test demo server stopped cleanly.

Stopped after Phase 5 completion — awaiting authorization before Phase 6.

