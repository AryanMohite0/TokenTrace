# TokenTrace 2.0 — Docker Desktop & Zeek Network Architecture

> **Status:** Phase 0 Corrected Baseline (Reuses PrivacyLENS Docker Desktop + Zeek setup)  
> **Supersedes:** Native Windows Zeek and standalone Ubuntu VM designs.

---

## 1. Verified Docker Desktop Topology on Windows 11

Inspected on 2026-12-06 via `docker info`, `docker network ls`, `docker image inspect`, and live controlled captures:

- **Host OS:** Windows 11 Home Single Language (`10.0.26300`, `x64`)
- **Docker Backend:** Docker Desktop `29.9.2` (`OSType=linux`, `KernelVersion=6.18.58.1-microsoft-standard-WSL2`, `Driver=overlayfs`, `Docker Compose v5.6.1`)
- **Available Docker Networks:** `bridge`, `host` (`9600019c7a26`), `none`
- **Cached Zeek Image:** `zeek/zeek:latest` (`3e411089767b`, `Zeek 9.0.2` on `Debian GNU/Linux 13 (trixie)`, `BSD-3-Clause`)
- **Host-Net Interfaces Inside `docker-desktop` WSL2 VM:** `eth0`, `docker0`, `lo`, `services1`, bridge interfaces (`br-*`)

```mermaid
flowchart LR
    subgraph WinHost["Windows 11 Primary Host"]
        Chrome["Chrome MV3 Extension\n• Personal Mode (standalone)\n• Dev Mode IndexedDB outbox\n• chrome.alarms uploader"]
        FastAPI["Windows Python FastAPI Companion\n• 127.0.0.1 API + Auth\n• ZeekLogParser streaming module\n• SQLite + Correlation + Opt-in Gemini"]
        BindLogs[("%LOCALAPPDATA%\\TokenTrace\\zeek-logs\n(User-ACL Bind Mount)")]
        Chrome -->|"POST /api/v1/events/batch"| FastAPI
        BindLogs -->|"Streaming JSONL read\n+ field allowlist"| FastAPI
    end

    subgraph DockerDesktop["Docker Desktop (WSL2 Linux Backend)"]
        Zeek["Zeek Container (zeek/zeek)\n• --network host\n• cap_add: NET_ADMIN, NET_RAW (non-privileged)\n• -C -i eth0 local LogAscii::use_json=T\n• -w /zeek/logs"]
        Zeek -->|"Writes rotated JSONL logs"| BindLogs
    end
```

---

## 2. Empirical Traffic Visibility Results (Critical Finding)

Controlled tests (`Tests D & E`) executed against live `zeek/zeek:latest` (`-C -i eth0 local LogAscii::use_json=T`) established exact capture coverage:

| Traffic Origin | Destination | Observed by Zeek on `eth0`? | Empirical Evidence |
|---|---|---:|---|
| **Windows host (`py -3.13`)** | `http://example.com/` (`HTTP 200`) | **NO (`0` packets)** | All `56` records in `conn.log` were `192.168.65.1 ↔ 192.168.65.7:2376` (Docker Desktop client ↔ engine API). Normal Windows NIC traffic bypasses WSL2 `eth0`. |
| **Container (`--network host` / `bridge`)** | `http://example.com/` (`HTTP 200`) | **YES** | Recorded in `conn.log` and `http.log`: `192.168.65.3:44614 → 172.66.147.243:80` (`host: example.com`, `method: GET`, `uid: CuLBMK159Cc2GiPSAe`). |
| **Windows Docker Client / Desktop UI** | `192.168.65.7:2376` | **YES** | Recorded `192.168.65.1 → 192.168.65.7:2376` (`api.moby.localhost`). |

### Architectural Consequence
- Docker Desktop's `--network host` captures **`docker-desktop` WSL2 VM `eth0` traffic**, **NOT** arbitrary Windows-host Wi-Fi/Ethernet Chrome traffic.
- TokenTrace 2.0 **MUST NOT claim** that running PrivacyLENS's Zeek container automatically observes all Windows Chrome browsing traffic.
- Independent Zeek corroboration applies honestly to:
  1. **Container-routed / containerized test-browser / Docker-proxied traffic**, and
  2. **Exposure Replay Lab / synthetic traffic** traversing the Docker network namespace (or captured PCAP replay in lab setups).
  Unrouted Windows Chrome traffic is labeled `traffic_outside_docker_capture_scope` (`Uncorrelated`) rather than silently faked.

---

## 3. Python Parser Placement Decision (Option A vs. Option B)

- **Empirical Test Result:** `docker volume inspect` confirmed Docker named volumes resolve to `/var/lib/docker/volumes/<name>/_data` inside WSL2, which Windows Python cannot read directly via Win32 paths. Meanwhile, binding a dedicated Windows directory (`-v "<win_dir>:/zeek/logs"`) allowed both Zeek (in container) and Windows `py -3.13` (`ZeekLogParser`) to write and read real JSONL logs immediately.
- **Decision (Option A with Verified Bind Mount):** Run `ZeekLogParser` inside the **single Windows Python companion** reading a dedicated, user-ACL-restricted bind mount (`%LOCALAPPDATA%\TokenTrace\zeek-logs`).
- **Why:** Complies with Section 9 (*"Do not introduce ... Another microservice just for log parsing"*), eliminates an extra Python container and cross-container auth token, keeps raw Zeek logs out of the Chrome extension/browser UI, and cleanly isolates `ZeekLogParser` as a modular component inside `companion/src/tokentrace/`.
