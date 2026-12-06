# TokenTrace 2.0 — Phase 3 Completion Report

> **Phase 3 Status:** **PASS (Python `pytest`: `25/25` including live Docker Desktop + Zeek `9.0.2` capture; JS `npm test`: `94/94`; Zero-Leak Audit: PASS; Real Chrome Interactive Verification: BLOCKED — Manual Verification Required)**  
> **Scope Compliance:** Integrated PrivacyLENS-pattern Docker Desktop Zeek capture, hardened streaming `ZeekLogParser`, sanitized `network.*.observed` schemas, SQLite/Alembic `0002_phase3_network_zeek`, authenticated sensor routes, and CLI `sensor` commands. **Phase 4 cross-layer correlation and Phase 6 Gemini AI are NOT implemented.**

---

## 1. PrivacyLENS Files & Configuration Reused

Inspected `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens` strictly read-only (`LICENSE` is empty/0 bytes; PrivacyLENS repository left completely unmodified):
- `infrastructure/docker/Dockerfile.zeek` (`FROM zeek/zeek:6.0.3`, `CMD ["-C", "-i", "eth0", "local"]`) → **Adapted** to pinned digest `zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366` (`zeek version 9.0.2`), explicit `-w /zeek/logs`, `LogAscii::use_json=T`, `Log::default_rotation_interval=3600secs`.
- `docker-compose.yml` (`network_mode: "host"`, `cap_add: [NET_ADMIN, NET_RAW]`, no `privileged: true`) → **Reused** least-privilege capabilities & host networking with TokenTrace-namespaced containers (`tokentrace-zeek-<run_id>`) and per-run Windows bind mounts (`%LOCALAPPDATA%\TokenTrace\zeek\runs\<run_id>\logs:/zeek/logs:rw`).
- `infrastructure/zeek/privacylens.zeek` → **Adapted** protocol pattern into [tokentrace.zeek](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/network-sensor/zeek/tokentrace.zeek) (`conn`, `dns`, `ssl`, `http`, `weird` JSONL without custom URI/secret logging).
- `apps/api/app/services/zeek_log_parser.py` (`ZeekLogParser`: `parse_zeek_tsv`, `parse_zeek_json_lines`, `detect_cname_cloaking`) → **Reused & hardened** in [parser.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/zeek/parser.py) with `1 MiB` line limits, immediate URI/cookie/auth stripping, and incremental streaming + rotation checkpointing in [log_reader.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/infrastructure/zeek/log_reader.py).
- **Not Reused:** PrivacyLENS `0.0.0.0` / wildcard CORS, `privacylens-extension` `chrome.cookies` / DNR blocking, Ollama/Gemma container, Next.js dashboard, STGNN.

## 2. Exact Docker Image, Zeek Version & Container Configuration

- **Pinned Image Reference:** `zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`
- **Verified Zeek Version:** `9.0.2` (`Debian GNU/Linux`, `linux/amd64`, Docker Desktop `29.9.2`).
- **Docker Arguments (`shell=False`, argument array):** `run -d --name tokentrace-zeek-<run_id> --label tokentrace.managed=true --label tokentrace.run_id=<run_id> --network host --cap-add NET_ADMIN --cap-add NET_RAW -w /zeek/logs -v <win_logs_dir>:/zeek/logs:rw <pinned_image> zeek -C -i eth0 local LogAscii::use_json=T Log::default_rotation_interval=3600secs`.
- **No `privileged: true`**, no auto-pull, no arbitrary client-supplied flags/images/mounts.

## 3. Capture-Scope Limitations (Explicit)

- Docker Desktop's `--network host` captures **`docker-desktop` WSL2 `eth0`** (`capture_scope = docker_visible_traffic`).
- Live Phase 3 testing (`test_c_d_e_f_p_live_docker_zeek_capture_and_scope_honesty`) confirmed container-originated HTTP traffic (`example.com`) was observed and persisted in SQLite, while an unrouted Windows-host HTTP request (`neverssl.com`) produced `0` matching observations in Zeek (`traffic_outside_docker_capture_scope`).
- Ordinary unrouted Windows-host Chrome traffic is explicitly outside this Docker capture scope; Personal Mode browser detection continues independently.

## 4. Network Event Contracts & SQLite Schema

- **Schemas (`shared/contracts/`):**
  - [network-connection.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-connection.v1.schema.json) (`network.connection.observed`)
  - [network-dns.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-dns.v1.schema.json) (`network.dns.observed`)
  - [network-tls.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-tls.v1.schema.json) (`network.tls.observed`)
  - [network-http.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-http.v1.schema.json) (`network.http.observed` — `zeek_uid`, `hostname`, `http_method`, `response_status` only; **zero** URIs, queries, headers, cookies, or bodies)
  - [network-protocol-anomaly.v1.schema.json](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/shared/contracts/network-protocol-anomaly.v1.schema.json) (`network.protocol_anomaly.observed`)
- **Alembic Migration `0002_phase3_network_zeek`:** Adds `zeek_runs`, `network_observations` (deterministic UUIDv5 `event_id` PK for idempotency), and `zeek_log_checkpoints` (updated atomically in the same SQLite transaction as `network_observations`).

## 5. Security & Resource Limits (`schemas.py`)

- `max_concurrent_containers = 1`, `max_log_line_bytes = 1 MiB`, `max_observations_per_run = 250,000`, `max_run_log_bytes = 512 MiB`, `default_test_duration_seconds = 180` (configurable), `network_retention_days = 7`, `run_metadata_retention_days = 30`.
- Raw log files (both active `*.log` and Zeek-rotated `*.YYYY-MM-DD-HH-MM-SS.log`) are deleted only after durable SQLite commit + checkpoint persistence (`prune_processed_raw_logs`).

## 6. Exact Files Changed & Created

- **Network Sensor Config & Contracts:** `network-sensor/{docker-compose.yml, zeek/tokentrace.zeek}`, `shared/contracts/network-{connection,dns,tls,http,protocol-anomaly}.v1.schema.json`.
- **Companion Python:** `domain/events/network_observation.py`, `infrastructure/persistence/{models.py, repositories.py, migrations/versions/0002_phase3_network_zeek.py}`, `infrastructure/zeek/{__init__,schemas,docker_client,availability,parser,normalizer,log_reader,cleanup,runner}.py`, `application/{ingest_network_observations,companion_status,retention_service}.py`, `api/{app.py, middleware/origin_validation.py, routes/network_sensor.py}`, `cli/main.py`.
- **Extension & Tests:** [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js), [panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.html), [panel.css](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.css), [panel.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel.js), [companion.test.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/companion.test.mjs), `companion/tests/{test_pairing.py, test_zeek_availability.py, test_zeek_parser.py, test_network_normalization.py, test_network_persistence.py, test_zeek_runner.py, test_capture_scope.py}`.

## 7. Verification Summary & Commands

- **`pytest`:** `25/25` passed (`53.33s`) — includes live Docker Desktop + Zeek `9.0.2` capture, rotated log handling, Windows-host negative control, mocked lifecycle/failure tests, and all Phase 2 tests.
- **`npm test`:** `94/94` passed (`4426.98ms`).
- **Start/Status/Stop Commands:**
  ```powershell
  companion\.venv\Scripts\python.exe -m tokentrace db upgrade
  companion\.venv\Scripts\python.exe -m tokentrace sensor check
  companion\.venv\Scripts\python.exe -m tokentrace sensor start --duration 180
  companion\.venv\Scripts\python.exe -m tokentrace sensor status
  companion\.venv\Scripts\python.exe -m tokentrace sensor stop
  ```
- **Remaining Blockers:** Real interactive Chrome UI pairing/sensor panel check (`BLOCKED`); Phase 4 cross-layer correlation and Phase 6 Gemini analysis are intentionally not implemented.

