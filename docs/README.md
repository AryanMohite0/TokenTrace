# TokenTrace Documentation Index

Welcome to the TokenTrace documentation hub. Start with [README.md](../README.md) for the top-level product overview, then use the sections below.

---

## Getting Started

- [Setup Guide](SETUP.md) — Installing dependencies, building `dist/extension`, loading Chrome, starting the FastAPI companion, running Alembic migrations, Docker/Zeek checks, and optional Gemini setup.
- [Development Guide](DEVELOPMENT.md) — Workspace architecture, frontend/extension bridge, backend modules, test suites, and legacy file preservation rules.
- [Troubleshooting](TROUBLESHOOTING.md) — Solutions for Vite `/` preview 404s, Chrome CLI `--load-extension` restrictions, DB migration upgrades (`0001` -> `0005`), companion `unavailable` vs `disconnected` states, and Zeek capture scope.
- [Contributing Guidelines](../CONTRIBUTING.md) — Non-negotiable security invariants and required pre-PR verification commands.

## Architecture & Security Specifications

- [TokenTrace v2 Index](v2/README.md) — Full index of v2 specifications, implementation roadmap, compatibility notes, and phase reports.
- [v2 System Architecture](v2/ARCHITECTURE.md) — Modular React MV3 extension + FastAPI companion + SQLite + Zeek architecture.
- [v2 Event Contracts & Transport](v2/EVENT_CONTRACTS.md) — Shared JSON schemas (`shared/contracts/`), `TT_*` messages, and HTTP ingestion APIs.
- [v2 Threat Model](v2/THREAT_MODEL_V2.md) — Trust boundaries, threat mitigations, loopback origin checks, and out-of-scope guarantees.
- [v2 Data Classification & Retention](v2/DATA_RETENTION.md) — Retention windows, pruning behavior, and metadata-only rules.
- [Docker & Zeek Network Architecture](v2/DOCKER_NETWORK_ARCHITECTURE.md) — Pinned `zeek/zeek` container design, `docker_visible_traffic` capture scope, and bind-mount log streaming.

## Architecture Decision Records (ADRs)

| ADR | Topic |
|---|---|
| [ADR-001](ADR/ADR-001-modular-monolith.md) | Modular Monolith Companion Structure |
| [ADR-002](ADR/ADR-002-python-fastapi.md) | Python FastAPI Local Companion |
| [ADR-003](ADR/ADR-003-sqlite-local-storage.md) | SQLite & Alembic Local Storage |
| [ADR-004](ADR/ADR-004-docker-zeek-network-node.md) | PrivacyLENS-Style Docker Desktop Zeek Network Node |
| [ADR-005](ADR/ADR-005-bpf-libpcap-zeek-capture.md) | BPF/libpcap Zeek Capture, Bind-Mount Volume & Streaming Parser |
| [ADR-006](ADR/ADR-006-indexeddb-event-outbox.md) | IndexedDB Event Outbox and Chrome Alarms Batch Uploader |
| [ADR-007](ADR/ADR-007-gemini-opt-in.md) | Opt-In Gemini Investigation Copilot |
| [ADR-008](ADR/ADR-008-personal-developer-modes.md) | Unified Detection Engine Serving Personal and Developer Modes |

## v0.1 Historical Baseline Documentation

Preserved intact alongside the v0.1.0 release baseline:
- [v0.1 Threat Model](THREAT_MODEL.md)
- [v0.1 Execution Plan](PHASE_PLAN.md)
- [v0.1 Phase 5 Validation Report](PHASE5_VALIDATION_REPORT.md)
- [v0.1 Final Chrome Acceptance Report](FINAL_CHROME_ACCEPTANCE_REPORT.md)

