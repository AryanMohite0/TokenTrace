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
  - Browser event factory (`lib/events.js`) and IndexedDB outbox (`lib/outbox.js`) enforce `browser-exposure.v1.schema.json` allowlists, exact origin parsing, and explicit rejection of 64-hex hashes, JWTs, query strings (`?`), fragments (`#`), embedded credentials (`@`), `requestId`, and payloads `> 16 KiB`.
  - Unacknowledged events are never silently dropped on overflow (`overflow_count` tracked and surfaced) and are not deleted merely on transient retry failure; Developer Mode requires explicit opt-in and never enables silently.
  - `ZeekLogParser` (Phase 3) strips HTTP `uri` query strings, `Authorization`/`Cookie` headers, and packet payloads before producing `network.*.observed` events.

### T2. Docker Container Privilege Escalation & Mount Exposure
- **Mitigation:**
  - Never use `privileged: true`. Grant strictly `cap_add: [NET_ADMIN, NET_RAW]` on the Zeek container.
  - Mount Zeek scripts `:ro` and restrict writable mounts solely to the dedicated `%LOCALAPPDATA%\TokenTrace\zeek-logs` bind directory.
  - Never expose the Docker daemon API (`2375`) to the network.
  - Keep credentials/API keys out of container environment variables and container logs.

### T3. Unauthorized Local FastAPI Access & Mixed Producer Authority
- **Mitigation:**
  - FastAPI binds strictly to `127.0.0.1` (never `0.0.0.0`, enforced in `CompanionSettings` and CLI).
  - Extension requests optional `http://127.0.0.1/*` host permission only when the user clicks **Pair companion**.
  - Pure ASGI middleware enforces exact `Host: 127.0.0.1:<port>` (DNS rebinding defense), non-wildcard `CORSMiddleware` + exact `Origin: chrome-extension://<configured-extension-id>` + `X-TokenTrace-Client` header, and a streaming `256 KiB` body cap (even when `Content-Length` is absent or spoofed).
  - One-time pairing codes live in process memory only (`3m` TTL, `5` attempts, constant-time compare); bearer tokens (`8h` TTL) live strictly in `chrome.storage.session` and only their SHA-256 digest is stored in SQLite `pairing_sessions`. Local administrator-level access or a fully compromised local user account remains outside the local protection boundary.
  - Network-event ingestion (Phase 3) will authenticate independently from browser-event submission. Zero arbitrary filesystem path or shell execution endpoints exist.

### T4. Untrusted Zeek Log Parsing & Disk Exhaustion
- **Mitigation:** Stream JSONL line-by-line (`<= 1 MiB` line limit, `<= 250,000` observations/run, `<= 512 MiB` run log storage cap), handle rotated `*.YYYY-MM-DD-HH-MM-SS.log` files and partial final lines without premature checkpointing, update `zeek_log_checkpoints` atomically in the same SQLite transaction as `network_observations`, skip malformed JSON/invalid IPs safely, and delete raw logs only after durable DB commit. Never pass raw Zeek logs or HTTP URIs to the browser extension or SQLite.

### T5. Prompt Injection & Visibility Overstatement
- **Mitigation:**
  - `GeminiCopilotService` sanitizes, collapses control chars, redacts 64-hex/JWT patterns, truncates (`<= 128` chars), and wraps untrusted Zeek DNS/TLS SNI/HTTP Host strings in `<<UNTRUSTED_WIRE_DATA:...>>` before optional Gemini calls; requires a locally computed sanitized preview + explicit `consent_granted=true` + matching `preview_digest`; enforces `GeminiInterpretationPayload` & `AiAnalysisCompletedEvent` Pydantic validation, `cited_evidence_ids` membership verification against `allowed_evidence_ids`, strict non-escalation against deterministic `outcome`, bounded timeouts/retries/RPM rate limits, and runtime API key scrubbing (`GEMINI_API_KEY` / `GOOGLE_API_KEY` read solely from environment and never persisted or logged).
  - Never claim Docker Zeek sees unrouted Windows Chrome NIC traffic (`Test D` proved `eth0` in Docker Desktop sees container/Docker-routed traffic, not ordinary Windows NIC traffic).
  - Phase 4 deterministic correlation (`CorrelationService`) never treats hostname-only or time-proximity-only agreement as proof, never picks a single candidate arbitrarily on ambiguous matches, and preserves `outside_capture_scope` when Windows Chrome events occur alongside unrelated Docker `eth0` traffic.
