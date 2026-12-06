# TokenTrace 2.0 — Threat Model (v2)

> **Baseline Carried Forward:** `docs/THREAT_MODEL.md` (v0.1.0)  
> **New Trust Boundaries Addressed in v2.0:** Chrome MV3 IndexedDB outbox, Windows loopback FastAPI API (`127.0.0.1`), Docker Desktop Zeek container + shared log bind mount, Windows `ZeekLogParser`, SQLite persistence, and opt-in Gemini API.

---

## 1. Trust Boundaries

1. **Web Page (Untrusted) ↔ Chrome Extension Content Script (`ISOLATED` world):** Page JS controls storage/requests; content script transmits only HMAC-SHA-256 fingerprints and safe metadata.
2. **Chrome Extension ↔ Windows FastAPI Companion (`127.0.0.1`):** Untrusted local pages/processes may probe loopback ports (CSRF, DNS rebinding).
3. **Docker Network Traffic (Untrusted) ↔ Zeek Container (`cap_add: NET_ADMIN, NET_RAW`):** Network packets, DNS names, TLS SNI, and HTTP Host headers are untrusted attacker-controllable inputs.
4. **Zeek Log Bind Mount (Untrusted Output) ↔ Windows `ZeekLogParser`:** Raw Zeek logs must be treated as untrusted input, never exposed to the browser/UI, and strictly allowlist-filtered.
5. **Windows Companion ↔ Gemini API (External Cloud, Opt-In Only):** Crossed strictly per user-consented incident with sanitized evidence previews only.

---

## 2. Threat Analysis & Mitigations

### T1. Secret Leakage into Outbox, Network Pipeline, SQLite, Logs, or Gemini
- **Mitigation:**
  - HMAC key (`tt_hmac_key_b64`) and vault remain in `chrome.storage.session`.
  - Browser outbox & FastAPI reject raw credentials, 64-hex hashes, query strings, request bodies, and cookie values.
  - `ZeekLogParser` strips HTTP `uri` query strings, `Authorization`/`Cookie` headers, and packet payloads before producing `network.*.observed` events.

### T2. Docker Container Privilege Escalation & Mount Exposure
- **Mitigation:**
  - Never use `privileged: true`. Grant strictly `cap_add: [NET_ADMIN, NET_RAW]` on the Zeek container.
  - Mount Zeek scripts `:ro` and restrict writable mounts solely to the dedicated `%LOCALAPPDATA%\TokenTrace\zeek-logs` bind directory.
  - Never expose the Docker daemon API (`2375`) to the network.
  - Keep credentials/API keys out of container environment variables and container logs.

### T3. Unauthorized Local FastAPI Access & Mixed Producer Authority
- **Mitigation:**
  - FastAPI binds strictly to `127.0.0.1` (never `0.0.0.0`).
  - Browser extension uses deliberate pairing → session-scoped bearer token in `chrome.storage.session` + `Origin`/`Host`/`Content-Type`/size (`<= 256 KiB`) checks.
  - Network-event ingestion authenticates independently from browser-event submission (separate producer identity & token/credential boundary). CORS is never treated as authentication.
  - Zero arbitrary filesystem path or shell execution endpoints.

### T4. Untrusted Zeek Log Parsing & Disk Exhaustion
- **Mitigation:** Stream JSONL line-by-line (`<= 1 MiB` line limit), skip malformed JSON safely (`Test H` verified), enforce log rotation & post-ingestion cleanup, and never expose raw Zeek logs directly to the extension/frontend.

### T5. Prompt Injection & Visibility Overstatement
- **Mitigation:**
  - Wrap/truncate untrusted Zeek DNS/SNI/Host strings before optional Gemini requests; require sanitized preview + consent; validate Pydantic output + evidence IDs.
  - Never claim Docker Zeek sees unrouted Windows Chrome NIC traffic (`Test D` proved `eth0` in Docker Desktop sees container/Docker-routed traffic, not ordinary Windows NIC traffic).
