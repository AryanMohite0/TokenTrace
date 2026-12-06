# ADR-005: BPF/libpcap Zeek Capture, Bind-Mount Volume & Streaming Parser

- **Status:** Accepted (Phase 0 Corrected Baseline)
- **Date:** 2026-12-06

## Context
PrivacyLENS's `docker-compose.yml` uses a Docker named volume (`zeek-logs:/zeek/logs:ro`) shared between the `zeek` container and an `api` container. On Windows Docker Desktop, named volumes reside inside WSL2 ext4 (`/var/lib/docker/volumes/.../_data`), inaccessible directly via Win32 paths to Windows Python, whereas a Windows bind mount is directly accessible.

## Decision
1. Run Zeek inside the single Docker container (`-C -i eth0 local ... LogAscii::use_json=T -w /zeek/logs`) with log rotation configured.
2. Mount a dedicated, user-ACL-protected Windows folder (`%LOCALAPPDATA%\TokenTrace\zeek-logs:/zeek/logs:rw`) and mount Zeek scripts `:ro` (Option A from Section 6).
3. Run PrivacyLENS's `ZeekLogParser` (hardened for streaming JSONL, `1 MiB` line limit, explicit allowlist, URI query stripping, and stable `event_id` generation) as a separated module inside the Windows Python companion (avoiding a second parser microservice container per Section 9).

## Alternatives Considered
1. **Docker named volume + second Python parser container (Option B):** Rejected as initial default because Section 9 prohibits adding another microservice just for log parsing, and named volumes aren't directly readable by Windows Python.

## Consequences
- Single Docker container + single Windows Python companion process.
- Raw Zeek logs are never exposed to the browser extension or frontend and are pruned after rotation/ingestion.

## Conditions for Reconsideration
- If Windows 9P/virtiofs bind-mount latency becomes a bottleneck under high packet rates, Option B (in-Docker parser forwarding batches) can be reconsidered via ADR.
