# TokenTrace 2.0 — Implementation Roadmap & Repository Plan

> **Phase 0 Corrected Baseline:** Windows Host + PrivacyLENS-Style Docker Desktop Zeek.

## Target Repository Layout
```text
TokenTrace/
├── extension/              # Chrome MV3 extension (from v0.1 files)
├── companion/              # Windows Python FastAPI companion (includes ZeekLogParser adapter)
├── network-sensor/         # TokenTrace Docker Compose + Zeek script overlay (PrivacyLENS pattern)
├── shared/{contracts,fixtures}/
├── docs/{v2,ADR}/
└── README.md
```

**Git Strategy:** Before Phase 1 code edits (with user approval), run `git init` inside `TokenTrace/`, tag `v0.1.0-baseline`, and develop on `v2-dev` while preserving `..\release\TokenTrace-0.1.0*`.

## Phased Roadmap

| Phase | Scope | Depends On | Exit Criteria |
|---|---|---|---|
| **Phase 0** *(Current)* | v0.1 audit, PrivacyLENS Docker/Zeek inspection, live traffic-visibility feasibility (`Tests A–J`), docs & ADRs | None | All Phase 0 tests executed & reported honestly; docs & ADRs complete |
| **Phase 1** | Browser event contracts, `IndexedDB` sanitized outbox, `chrome.alarms` uploader, mode toggle, v0.1 CSS empty-state & calm title fixes | Phase 0 approved | Outbox rejects forbidden inputs, `chrome.alarms` retry/ack tested, v0.1 regression passes |
| **Phase 2** | Windows Python FastAPI companion (`127.0.0.1`), SQLite + SQLAlchemy 2 + Alembic, separate browser & network auth, idempotency | Phase 1 | `pytest` passes auth, idempotency, retention; live extension pairing works |
| **Phase 3** | Docker Desktop Zeek compose integration (`-w /zeek/logs`, `LogAscii::use_json=T`, rotation) + Windows `ZeekLogParser` streaming reader on bind mount | Phase 2 | Container writes rotated JSONL logs; Windows parser streams allowlisted `network.*.observed` into FastAPI cleanly |
| **Phase 4** | Network normalization + deterministic 4-tier correlation + false-correlation & out-of-scope (`traffic_outside_docker_capture_scope`) tests | Phase 3 | Normalizer & false-correlation suites pass |
| **Phase 5** | Exposure Replay Lab (container-routed / Docker-proxied lab scenarios + loopback replay) | Phase 4 | End-to-end lab replay → Docker Zeek → correlated incident verified |
| **Phase 6** | Opt-in Gemini Investigation Copilot (`google-genai`, sanitized preview + consent, Pydantic & evidence-ID checks) | Phase 4 | Consent, injection defense, and offline degradation pass |
| **Phase 7** | Personal & Developer UI refinement (trust revocation, provenance timeline, Zeek explorer, sanitized exports) | Phases 1–6 | Personal Mode verified 100% standalone without Docker/Python |
| **Phase 8** | Hardening, benchmarks, v2.0.0 packaging, interactive Chrome + Docker E2E acceptance | Phases 1–7 | Full suites & real Chrome validation pass |
