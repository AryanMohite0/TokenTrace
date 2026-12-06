# TokenTrace 2.0 — Implementation Roadmap & Repository Plan

> **Phase 0 Corrected Baseline:** Windows Host + PrivacyLENS-Style Docker Desktop Zeek.

## Target Repository Layout
```text
TokenTrace/
├── manifest.json           # Chrome MV3 extension root (v0.1 preserved files + Phase 1 permissions)
├── background/             # MV3 service worker orchestrator
├── content/                # ISOLATED-world storage/cookie scanner (unchanged from v0.1)
├── lib/                    # Shared deterministic engine (core.js) + Phase 1 events/outbox/uploader
├── ui/                     # Side panel UI (Personal Mode + opt-in Developer Mode outbox controls)
├── shared/contracts/       # Canonical JSON Schema contracts (browser-exposure.v1.schema.json)
├── tests/                  # Node automated test suites (v0.1 regression + Phase 1 suites)
├── companion/              # Windows Python FastAPI companion (Phase 2)
├── network-sensor/         # TokenTrace Docker Compose + Zeek script overlay (Phase 3)
└── docs/{v2,ADR}/
```

**Git Strategy:** Independent Git repository initialized inside `TokenTrace/` (`v0.1.0-baseline` branch preserving exact v0.1 release source + tests; `v2-dev` branch for TokenTrace 2.0 development; `..\release\TokenTrace-0.1.0*` preserved untouched).

## Phased Roadmap

| Phase | Scope | Depends On | Exit Criteria |
|---|---|---|---|
| **Phase 0** *(Done)* | v0.1 audit, PrivacyLENS Docker/Zeek inspection, live traffic-visibility feasibility (`Tests A–J`), docs & ADRs | None | All Phase 0 tests executed & reported honestly; docs & ADRs complete |
| **Phase 1** *(Done — Automated Verified; Real Chrome Pending)* | Browser event contract (`shared/contracts/browser-exposure.v1.schema.json`), `lib/events.js`, IndexedDB outbox (`lib/outbox.js`), `lib/uploader.js` + `chrome.alarms` scheduler, Developer Mode opt-in UI | Phase 0 approved | `92/92` Node tests pass (`Tests A–Q` + v0.1 regression); Zero-Leak Audit passes; real Chrome reload pending manual verification |
| **Phase 2** *(Done — Automated + Live Loopback Uvicorn Verified; Real Chrome Pending)* | Windows Python FastAPI companion (`127.0.0.1:8765`), SQLite + SQLAlchemy 2 + Alembic, one-time pairing & SHA-256 session tokens, streaming `256 KiB` limit, idempotent batch ingestion, `tokentrace` CLI, extension loopback pairing & HTTP transport | Phase 1 | `16/16` `pytest` (including live Uvicorn HTTP) + `94/94` Node tests pass; real Chrome interactive pairing pending manual verification |
| **Phase 3** *(Done — Live Docker Zeek + Automated Verified; Real Chrome Pending)* | Docker Desktop Zeek 9.0.2 integration (`zeek/zeek@sha256:3e411089...`, `--network host`, `NET_ADMIN`/`NET_RAW`, per-run bind mounts), hardened PrivacyLENS `ZeekLogParser` + rotated log checkpoints, 5 `network.*.observed` schemas, Alembic `0002_phase3_network_zeek`, `/api/v1/network-sensor/*` & CLI `sensor` | Phase 2 | `25/25` `pytest` (including live Docker Zeek capture & Windows-host negative control) + `94/94` Node tests pass |
| **Phase 4** *(Done — Hardened & Verified; Interactive Extension Panel Pending)* | Deterministic `CorrelationService` + SQL `UNION ALL` timeline service, `exposure-correlation.v1.schema.json`, SQLite `exposure_correlations` + `exposure_correlation_candidates` + Alembic `0003`/`0004`, `/api/v1/correlations*` & `/api/v1/timeline`, CLI `correlate`, Developer Mode timeline UI (`#timelineBlock`) | Phase 3 | False-correlation, capture-scope honesty, retention, query-bound & schema suites pass; Personal Mode independent |
| **Phase 5** *(Done — Revised Two-Track Scope Verified; Cross-Source Correlation Deferred)* | Exposure Replay Lab: Track A loopback browser scenarios in `demo/server.mjs` (P1–P5, P8–P9 + Base64, Path, preflighted CORS) + Track B independent Docker/Zeek `9.0.2` replay (`ReplayLabService`, `/api/v1/lab/*`, `tokentrace lab` CLI, Developer Mode lab investigation view) | Phase 4 | Track A & live Track B Docker/Zeek verified independently; verified browser-to-network correlation deferred due to Windows Docker `eth0` capture boundary |
| **Phase 6** *(Done — Live Gemini API + Mocked + Offline Verified; Interactive Panel Pending)* | Opt-in Gemini Investigation Copilot (`google-genai`, `gemini-3.5-flash-lite`, sanitized preview + explicit consent + digest binding, Pydantic & evidence-ID verification, non-escalation guard, Alembic `0005_phase6_ai_analyses`, `/api/v1/ai/*` & CLI `ai`, Developer Mode consent UI) | Phase 4 | Consent, injection defense, non-escalation, zero-key-leak, offline degradation (`pytest` + `npm test`), and live `gemini-3.5-flash-lite` end-to-end HTTP preview/consent/analyze verification pass; Chrome interactive panel clicking remains pending manual test |
| **Phase 7** *(Done — Build, Unit/React & Chrome 158 Visual QA Verified; Manual `chrome://extensions` Load Pending)* | React 19 + Vite 8 + Lucide React migration (`src/panel/` → `dist/extension/`), Pink Glassmorphism design system, Personal Mode & Privacy Center (with destination trust revocation), organized Developer Mode workspace, Vitest + Testing Library UI suite, Chrome `158` visual QA across `320px`–`450px` | Phases 1–6 | Personal Mode verified 100% standalone without Docker/Python; `dist/extension/` builds cleanly under MV3 CSP; Vitest + Node + Python suites and Chrome `158` screenshot QA pass; manual `chrome://extensions` Load unpacked pending human click |
| **Phase 8** | Hardening, benchmarks, v2.0.0 packaging, interactive Chrome + Docker E2E acceptance | Phases 1–7 | Full suites & real Chrome validation pass |
