# Windows Host + Docker Desktop Setup & Environment Verification

> **Phase 0 Status:** **VERIFIED ON HOST** — Docker Desktop (`29.9.2`, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`) and `zeek/zeek:latest` (`Zeek 9.0.2`) are installed, tested, and operational.  
> **Note:** No standalone Ubuntu VM or native Windows Zeek build is required or allowed.

---

## 1. Observed Host & Docker Environment (2026-12-06)

| Component | Observed Value | Status |
|---|---|---|
| **Windows OS** | Microsoft Windows 11 Home Single Language (`10.0.26300`, `x64`, `15.71 GB` RAM) | Verified |
| **Docker Desktop** | `29.9.2` (`OSType=linux`, `WSL2`, `overlayfs`, `Docker Compose v5.6.1`) | Running & Verified |
| **Zeek Docker Image** | `zeek/zeek:latest` (`3e411089767b`, `Zeek 9.0.2`, `Debian 13 trixie`, `BSD-3-Clause`) | Cached & Verified (`zeek --version`) |
| **Windows Python** | `Python 3.13` (`fastapi 0.141.1`, `pydantic 2.13.5`, `uvicorn 0.53.0`, `httpx 0.28.1`), `Python 3.14.7`, `uv.exe` | Verified |
| **Node.js** | `v26.7.0` (`77/77` v0.1 tests pass) | Verified |

---

## 2. TokenTrace Docker Sensor Runtime Configuration

TokenTrace reuses PrivacyLENS's container execution parameters cleanly without modifying `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens`:

- **Network mode:** `network_mode: "host"` (explicitly required to match PrivacyLENS `docker-compose.yml`).
- **Least-privilege capabilities:** `cap_add: [NET_ADMIN, NET_RAW]` (never `privileged: true`).
- **Mounts:**
  - Read-only script/config mount (e.g., `./network-sensor/zeek/tokentrace.zeek:/usr/local/zeek/share/zeek/site/tokentrace.zeek:ro`).
  - Dedicated writable log bind mount (`%LOCALAPPDATA%\TokenTrace\zeek-logs:/zeek/logs:rw`), never mounting user home/repo directories writable.
- **Working directory & command:** `-w /zeek/logs`, `zeek -C -i eth0 local ... LogAscii::use_json=T`.
- **Log rotation & cleanup:** Configure Zeek log rotation (`Log::default_rotation_interval = 1 hr` / size cap) and Windows companion post-ingestion pruning so raw Zeek logs do not grow unbounded.
- **Docker daemon security:** Keep Docker daemon TLS/named-pipe local-only; never expose Docker TCP socket (`2375`) to the network.
