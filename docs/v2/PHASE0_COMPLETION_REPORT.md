# TokenTrace 2.0 — Phase 0 Completion Report (Docker Desktop + PrivacyLENS Zeek Architecture)

> **Phase 0 Status:** **PASS WITH EXPLICIT CAPTURE-SCOPE LIMITATION (Tests A–H, J: PASS; Test I FastAPI Runtime: NOT RUN — Contract Design Validated; Host Chrome Traffic Visibility: LIMITED TO DOCKER/CONTAINER-ROUTED TRAFFIC)**  
> **Supersedes:** Native Windows Zeek and standalone Ubuntu VM Phase 0 baselines.  
> **Scope Compliance:** Phase 0 architecture correction and feasibility tests only. PrivacyLENS repository left completely unmodified; zero TokenTrace Phase 1/2 production code written; temporary test containers and Docker volumes cleaned up.

---

## 1. Feasibility Gate Verdict

**Gate Question:** *Can the existing PrivacyLENS Docker-based Zeek setup reliably observe the intended network traffic, write structured logs and feed sanitized observations into TokenTrace?*

- **Zeek Container Startup, JSONL Logging & Python Parsing:** **PASS** — `zeek/zeek:latest` (`Zeek 9.0.2` on `Debian GNU/Linux 13`) started cleanly on Docker Desktop (`29.9.2`, WSL2 `6.18.58.1`), mounted PrivacyLENS's `privacylens.zeek` read-only, wrote JSONL logs (`conn.log`, `http.log`, `packet_filter.log`, `stats.log`, `reporter.log`, `loaded_scripts.log`), captured container-originated HTTP traffic (`192.168.65.3 → 172.66.147.243:80`, `example.com`), and parsed cleanly through PrivacyLENS's `ZeekLogParser`.
- **Unrouted Windows-Host Traffic Visibility (`Test D`):** **FAIL / SCOPE LIMITATION** — Ordinary Windows-host traffic (`py -3.13` requesting `http://example.com/`) was **NOT** observed on `eth0` inside `--network host` (`0` external packets captured; all `56` `conn.log` entries were `192.168.65.1 ↔ 192.168.65.7:2376` Docker Engine API traffic). Because Docker Desktop runs on WSL2, `eth0` observes **Docker/container-routed traffic**, NOT unrouted Windows Chrome NIC traffic.

---

## 2. Exact PrivacyLENS Reused Artifacts & Configuration

Read-only inspection of `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens` (`sec-branch` / `main`, `HEAD = f4f2aed`):

| Artifact | Verified Implementation | TokenTrace 2.0 Disposition |
|---|---|---|
| `infrastructure/docker/Dockerfile.zeek` | `FROM zeek/zeek:6.0.3`, copies `privacylens.zeek`, `@load site/privacylens.zeek`, `ENTRYPOINT ["zeek"]`, `CMD ["-C", "-i", "eth0", "local"]` | **Reused pattern** (`zeek/zeek`, `-C -i eth0 local LogAscii::use_json=T -w /zeek/logs`) |
| `docker-compose.yml` | `zeek` service (`network_mode: host`, `cap_add: [NET_ADMIN, NET_RAW]`, volume `zeek-logs:/usr/local/zeek/logs`) | **Reused pattern** (no `privileged: true`; bind mount replaces named volume) |
| `infrastructure/zeek/privacylens.zeek` | Loads `base/protocols/{http,ssl,dns}`; writes `PrivacyLens::LOG` (`privacylens_audit`) | **Adapted pattern** (read-only script mount, metadata-only JSONL) |
| `apps/api/app/services/zeek_log_parser.py` | `ZeekLogParser` (`parse_zeek_tsv`, `parse_zeek_json_lines`, `detect_cname_cloaking`) | **Reused & hardened** in Windows companion (`1 MiB` line cap, field allowlist) |
| `apps/api/app/models/database.py` | SQLite via SQLAlchemy (`sqlite:///./privacylens.db`) | **Reused baseline** (+ Alembic migrations) |
| `apps/api/app/main.py`, `privacylens-extension/*` | `0.0.0.0:8000`, `allow_origins=["*"]`, `chrome.cookies`, DNR blocking | **Rejected** (replaced with `127.0.0.1` + auth + TokenTrace v0.1 sensor) |

Full 14-point technical map: [PRIVACYLENS_DOCKER_REUSE_MATRIX.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRIVACYLENS_DOCKER_REUSE_MATRIX.md).

---

## 3. Shared Log Volume & Python Parser Placement Decision

- **Empirical Volume Check:** `docker volume inspect tokentrace-zeek-phase0-vol` returned `Mountpoint=/var/lib/docker/volumes/tokentrace-zeek-phase0-vol/_data` (inside WSL2 ext4, not directly readable via standard Win32 paths by Windows Python).
- **Selected Architecture (Option A — Verified Windows Bind Mount):** Mount a dedicated, user-ACL-protected Windows folder (`%LOCALAPPDATA%\TokenTrace\zeek-logs:/zeek/logs:rw`) into the single Zeek container (`-w /zeek/logs`), and run `ZeekLogParser` as an isolated streaming module inside the **Windows Python companion**.
- **Rationale:** Satisfies Section 6 (verified accessible mount) and Section 9 (*"Do not introduce ... Another microservice just for log parsing"*), avoids a second Python parser container, and keeps raw Zeek logs out of the browser extension/UI.

---

## 4. Dedicated Test Results (Tests A–J + v0.1 Regression)

| Test | Execution Method | Status | Observed Evidence |
|---|---|---|---|
| **v0.1 Baseline (`npm test`)** | Executed `node --test tests/*.test.mjs` after final doc edits | **PASS** | `77/77` passed, `0` failed, `0` skipped (`3263 ms`); `TokenTrace-0.1.0.zip` SHA-256 unchanged (`72BF3E4D...BB3`). |
| **Test A — Docker readiness** | Executed `docker info`, `docker network ls`, `docker image inspect zeek/zeek:latest` | **PASS** | Docker Desktop `29.9.2` (`WSL2 6.18.58.1`, `overlayfs`); `host`/`bridge` networks present; `zeek/zeek:latest` (`3e411089767b`, `701 MB`) cached. |
| **Test B — Zeek startup** | Executed `zeek --version` & live `-C -i eth0 local LogAscii::use_json=T` container (`network host`, `NET_ADMIN`/`NET_RAW`) | **PASS** | `zeek version 9.0.2` (`Debian GNU/Linux 13`); container ran `Up 3 seconds`, logged `listening on eth0`, exited cleanly on `docker stop` (`843 packets received, 0 dropped`). |
| **Test C — Shared log volume** | Tested both named volume (`tokentrace-zeek-phase0-vol`) and Windows bind mount (`scratch\zeek-test-logs`) with `-w /zeek/logs` | **PASS** | Zeek wrote `conn.log` (`41,418 B`), `http.log` (`45,089 B`), `files.log`, `packet_filter.log`, `stats.log`, `reporter.log`, `loaded_scripts.log` directly to `/zeek/logs`. |
| **Test D — Windows host traffic visibility** | Windows `py -3.13` requested `http://example.com/` (`HTTP 200`) during live Zeek capture on `eth0` | **FAIL (Expected Topology Limit)** | `0` external packets to `example.com` observed on `eth0`; all `56` `conn.log` entries were `192.168.65.1 ↔ 192.168.65.7:2376` (Docker Desktop client↔daemon). |
| **Test E — Container traffic visibility** | Executed `python3 urllib.request` inside `--network host` and `bridge` containers requesting `http://example.com/` (`HTTP 200`) | **PASS** | Captured in `conn.log` & `http.log`: `192.168.65.3:44614 → 172.66.147.243:80` (`host: example.com`, `method: GET`, `uid: CuLBMK159Cc2GiPSAe`, `status_code: 200`). |
| **Test F — Python parser** | Executed PrivacyLENS `ZeekLogParser.parse_zeek_json_lines` via `py -3.13` on live generated `http.log` record (`CuLBMK159Cc2GiPSAe`) | **PASS** | Parsed live JSONL record cleanly (`uid=CuLBMK159Cc2GiPSAe`, `proto=http`, `host=example.com`, `method=GET`). |
| **Test G — Privacy** | Normalized live Zeek record via TokenTrace `network.http.observed` allowlist + ran forbidden-field validation | **PASS** | Verified `uri`, raw credentials, request bodies, cookie values, and 64-hex HMAC hashes excluded from normalized event output. |
| **Test H — Failure handling** | Tested malformed JSONL recovery (`ZeekLogParser`) + missing container (`docker inspect`) + missing volume (`docker volume inspect`) | **PASS** | `ZeekLogParser` skipped `{broken json` and recovered `1` valid record; Docker returned explicit non-zero errors for missing container/volume. |
| **Test I — FastAPI integration** | Contract & schema design verified in [EVENT_CONTRACTS.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/EVENT_CONTRACTS.md) | **NOT RUN (Phase 2 Scope)** | TokenTrace FastAPI companion endpoints are deferred to Phase 2 per Phase 0 stop condition. |
| **Test J — Resource and cleanup** | Removed temporary containers (`tokentrace-zeek-*`), named volume (`tokentrace-zeek-phase0-vol`), and scratch `zeek-test-logs` | **PASS** | `docker ps -a --filter name=tokentrace` and `docker volume ls --filter name=tokentrace` returned empty. |

---

## 5. Remaining Limitations & Blockers

1. **Docker Desktop `eth0` Traffic Visibility Limitation (Architectural Constraint):**
   - `Test D` proved ordinary Windows-host Chrome traffic bypasses Docker Desktop's WSL2 `eth0`.
   - **Mitigation for Developer Mode & Replay Lab (Phases 3–5):** Corroborated Zeek observations apply to **containerized/Docker-routed/proxy-routed test traffic** (e.g., Exposure Replay Lab traffic or a containerized test browser/proxy traversing Docker Desktop). Unrouted Windows browser connections MUST be marked `traffic_outside_docker_capture_scope` (`Uncorrelated`).
2. **PrivacyLENS `Dockerfile.zeek` `WORKDIR` vs. `docker-compose.yml` Volume Path Discrepancy:**
   - PrivacyLENS's `Dockerfile.zeek` sets `WORKDIR /zeek` while `docker-compose.yml` mounts `/usr/local/zeek/logs`. TokenTrace fixes this cleanly by setting `-w /zeek/logs` (`working_dir: /zeek/logs`).
3. **Log Rotation Not Configured in PrivacyLENS:**
   - TokenTrace Phase 3 will enable Zeek log rotation + post-ingestion pruning inside `%LOCALAPPDATA%\TokenTrace\zeek-logs`.
4. **Git Isolation Decision (Before Phase 1):**
   - Pending user approval to run `git init` inside `TokenTrace/` (`v0.1.0-baseline` tag + `v2-dev` branch) so `TokenTrace/` does not inherit `C:\Users\ACER ASPIRE 5\.git`.

---

## 6. Updated & Created Phase 0 Documents

- **Created:** [PRIVACYLENS_DOCKER_REUSE_MATRIX.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRIVACYLENS_DOCKER_REUSE_MATRIX.md)
- **Repurposed (from `VM_NETWORK_ARCHITECTURE.md`):** [DOCKER_NETWORK_ARCHITECTURE.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/DOCKER_NETWORK_ARCHITECTURE.md)
- **Updated `docs/v2/`:** [ARCHITECTURE.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/ARCHITECTURE.md), [THREAT_MODEL_V2.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/THREAT_MODEL_V2.md), [PRIVACYLENS_ADAPTATION.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRIVACYLENS_ADAPTATION.md), [WINDOWS_UBUNTU_SETUP.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/WINDOWS_UBUNTU_SETUP.md), [PRD_V2.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRD_V2.md), [EVENT_CONTRACTS.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/EVENT_CONTRACTS.md), [DATA_RETENTION.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/DATA_RETENTION.md), [TEST_STRATEGY.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/TEST_STRATEGY.md), [IMPLEMENTATION_ROADMAP.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/IMPLEMENTATION_ROADMAP.md), [PHASE0_COMPLETION_REPORT.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PHASE0_COMPLETION_REPORT.md)
- **Updated `docs/ADR/`:** [ADR-001](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/ADR/ADR-001-modular-monolith.md), [ADR-002](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/ADR/ADR-002-python-fastapi.md), [ADR-004](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/ADR/ADR-004-docker-zeek-network-node.md) (renamed from `ADR-004-ubuntu-vm-network-node.md`), [ADR-005](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/ADR/ADR-005-bpf-libpcap-zeek-capture.md), [ADR-008](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/ADR/ADR-008-personal-developer-modes.md)
