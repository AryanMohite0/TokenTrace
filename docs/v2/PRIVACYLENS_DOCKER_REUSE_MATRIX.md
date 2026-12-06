# PrivacyLENS Docker & Zeek Reuse Matrix

> **Inspected Repository (Read-Only):** `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens` (`sec-branch` / `main`, `HEAD = f4f2aed`)  
> **Rule:** Distinguish source-verified facts from runtime observations and planned adaptations.

---

## 1. 14-Point PrivacyLENS Technical Reuse Map

| # | Component | Observed in PrivacyLENS Source / Docker Host | Verification Basis | TokenTrace 2.0 Reuse Decision |
|---|---|---|---|---|
| 1 | **Docker base image** | `FROM zeek/zeek:6.0.3` in `infrastructure/docker/Dockerfile.zeek`; host Docker cache currently has `zeek/zeek:latest` (`3e411089767b`, `Debian GNU/Linux 13 (trixie)`, `701 MB`) | Source inspection + `docker images` | **Reuse** `zeek/zeek` base image (pin tested tag in Phase 3 `docker-compose` / compose profile; reuse cached image if matching or verified) |
| 2 | **Zeek installation method** | Official pre-built `zeek/zeek` image; copies `infrastructure/zeek/privacylens.zeek` to `/usr/local/zeek/share/zeek/site/privacylens.zeek` and appends `@load site/privacylens.zeek` to `local.zeek` | `Dockerfile.zeek` inspection | **Reuse pattern** via read-only bind mount or clean TokenTrace Zeek script overlay without altering PrivacyLENS files |
| 3 | **Zeek version** | `6.0.3` declared in `Dockerfile.zeek`; **`9.0.2`** observed via `zeek --version` in cached `zeek/zeek:latest` | `Dockerfile.zeek` + `docker run zeek --version` | **Reuse** (`zeek/zeek:latest` `9.0.2` verified operational on this host) |
| 4 | **Container entrypoint** | `ENTRYPOINT ["zeek"]` | `Dockerfile.zeek` | **Reuse** |
| 5 | **Zeek command & args** | `CMD ["-C", "-i", "eth0", "local"]` (`-C` ignores checksum offload errors, `-i eth0` captures `eth0`, `local` loads `site/local.zeek`) | `Dockerfile.zeek` + live capture test | **Reuse + add** `LogAscii::use_json=T` & rotation config (`Log::default_rotation_interval`) |
| 6 | **Network mode** | `network_mode: "host"` + `cap_add: [NET_ADMIN, NET_RAW]` | `docker-compose.yml` + live capture test | **Reuse** least-privilege `cap_add` (`NET_ADMIN`, `NET_RAW`, non-`privileged`) with documented Docker Desktop `eth0` visibility scope |
| 7 | **Interface selected** | `eth0` (inside `docker-desktop` WSL2 VM: `KernelVersion=6.18.58.1-microsoft-standard-WSL2`, IP `192.168.65.3`) | Live test (`conn.log`, `reporter.log`) | **Reuse** `eth0` (with explicit limitation: sees Docker/container/WSL2-proxied traffic, NOT unrouted Windows NIC traffic) |
| 8 | **BPF / libpcap config** | Default libpcap filter (`packet_filter.log`: `ip or not ip`); no custom `.bpf` file in PrivacyLENS | `packet_filter.log` runtime output | **Reuse** standard libpcap in Zeek; optional scoped BPF filter in Phase 3 to exclude noisy Docker Desktop daemon API (`port 2376`) |
| 9 | **Docker volume definition** | Named volume `zeek-logs` mounted `:rw` in `zeek` at `/usr/local/zeek/logs` and `:ro` in `api` at `/zeek/logs` | `docker-compose.yml` + `docker volume inspect` | **Adapt to Windows bind mount** (`%LOCALAPPDATA%\TokenTrace\zeek-logs:/zeek/logs`) so Windows Python reads logs directly without a second microservice container |
| 10 | **Actual path Zeek writes logs** | `Dockerfile.zeek` sets `WORKDIR /zeek` while `docker-compose.yml` mounts `zeek-logs:/usr/local/zeek/logs` (mismatch in PrivacyLENS!) | `Dockerfile.zeek` vs `docker-compose.yml` | **Fix in TokenTrace** by explicitly setting `-w /zeek/logs` (`working_dir: /zeek/logs`) |
| 11 | **Process reading `/zeek/logs`** | `apps/api` container (`ZEEK_LOG_PATH=/zeek/logs/privacylens_audit.log`) via `ZeekLogParser` | `docker-compose.yml` + `gemma_zeek_engine.py` | **Adapt:** Windows Python companion `ZeekLogParser` module streams `/zeek/logs` bind mount directly |
| 12 | **How Python accesses logs** | Containerized `api` reads `/zeek/logs`; external callers `POST /api/v1/policy/zeek-logs-audit` | `policy.py` + `docker-compose.yml` | **Option A selected:** Windows Python streams verified bind mount (`%LOCALAPPDATA%\TokenTrace\zeek-logs`)—no second parser container/microservice |
| 13 | **Log rotation & cleanup** | None implemented in `Dockerfile.zeek` or `docker-compose.yml` | Repo inspection | **Add in TokenTrace:** Zeek log rotation + bounded size/age cleanup after ingestion |
| 14 | **How app consumes parsed data** | `ZeekLogParser` → `ZeekEvidenceRecord` → `GemmaZeekEngine.audit_with_zeek` | `zeek_log_parser.py` + `gemma_zeek_engine.py` | **Adapt:** `ZeekLogParser` streaming JSONL → field allowlist → `network.*.observed` → Windows SQLite + correlation engine |

---

## 2. Exact Files Reused vs. Not Reused

- **Reused / Adapted:** `infrastructure/docker/Dockerfile.zeek` (command & caps pattern), `infrastructure/zeek/privacylens.zeek` (SNI/HTTP hook pattern), `apps/api/app/services/zeek_log_parser.py` (`parse_zeek_json_lines`, `parse_zeek_tsv`, `detect_cname_cloaking`), `apps/api/app/models/database.py` (SQLite + SQLAlchemy baseline).
- **Not Reused (Rejected):** `apps/api/app/main.py` insecure `0.0.0.0` + `allow_origins=["*"]`, `privacylens-extension` `chrome.cookies` & DNR blocking, `Modelfile.gemma4` / Ollama container, `apps/dashboard` Next.js (deferred), `stgnn_engine.py` (deferred).

