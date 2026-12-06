# TokenTrace 2.0 Documentation Index

Version 2 extends the local MV3 credential exposure monitor with an opt-in Python FastAPI companion, SQLite persistence, Docker Desktop Zeek `9.0.2` network capture, Exposure Replay Lab, opt-in Gemini Copilot, and a React 19 glassmorphism side panel.

---

## Core Architecture & Contracts

| Document | Description |
|---|---|
| [PRD_V2.md](PRD_V2.md) | Product requirements, Personal vs Developer isolation, and non-goals |
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end v2 system design across Chrome MV3, FastAPI companion, and Docker Zeek |
| [EVENT_CONTRACTS.md](EVENT_CONTRACTS.md) | Canonical event envelopes, HTTP ingestion/query endpoints, and privacy guarantees |
| [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md) | Multi-phase delivery roadmap (Phases 0–7) |
| [THREAT_MODEL_V2.md](THREAT_MODEL_V2.md) | Threat boundaries, loopback/origin authentication, and failure-mode controls |
| [DATA_RETENTION.md](DATA_RETENTION.md) | Retention TTLs, pruning queries, and zero-secret persistence policies |
| [DOCKER_NETWORK_ARCHITECTURE.md](DOCKER_NETWORK_ARCHITECTURE.md) | Container topology, capture interface boundaries, and safe log rotation |
| [TEST_STRATEGY.md](TEST_STRATEGY.md) | Unit, integration, E2E, schema, and browser acceptance testing approach |

## Reuse Matrices & Compatibility Notes

| Document | Description |
|---|---|
| [V0_1_REUSE_MATRIX.md](V0_1_REUSE_MATRIX.md) | Reuse mapping from TokenTrace v0.1 modules into v2 |
| [PRIVACYLENS_ADAPTATION.md](PRIVACYLENS_ADAPTATION.md) | PrivacyLENS sensor concepts adapted into TokenTrace 2.0 |
| [PRIVACYLENS_DOCKER_REUSE_MATRIX.md](PRIVACYLENS_DOCKER_REUSE_MATRIX.md) | File-level Docker and Zeek script adaptation audit |
| [WINDOWS_UBUNTU_SETUP.md](WINDOWS_UBUNTU_SETUP.md) | Windows host + Docker Desktop Zeek setup & environment notes |
| [WINDOWS_ZEEK_COMPATIBILITY.md](WINDOWS_ZEEK_COMPATIBILITY.md) | Historical native-Windows Zeek report (`[SUPERSEDED]` by Docker Desktop `zeek/zeek`) |

## Phase Reports & Audits

| Report | Scope |
|---|---|
| [PHASE0_COMPLETION_REPORT.md](PHASE0_COMPLETION_REPORT.md) | Phase 0: Environment baseline, Docker Desktop Zeek probe, ADRs & specs |
| [PHASE1_COMPLETION_REPORT.md](PHASE1_COMPLETION_REPORT.md) | Phase 1: IndexedDB outbox, alarms uploader, shared schemas, Developer opt-in |
| [PHASE2_COMPLETION_REPORT.md](PHASE2_COMPLETION_REPORT.md) | Phase 2: FastAPI companion, SQLite schema `0001`, pairing & loopback auth |
| [PHASE3_COMPLETION_REPORT.md](PHASE3_COMPLETION_REPORT.md) | Phase 3: Docker Zeek `9.0.2` runner, streaming log parser, migration `0002` |
| [PHASE4_COMPLETION_REPORT.md](PHASE4_COMPLETION_REPORT.md) | Phase 4: Conservative cross-source correlation, timeline API, migration `0003` |
| [PHASE4_CORRELATION_INTEGRITY_AUDIT.md](PHASE4_CORRELATION_INTEGRITY_AUDIT.md) | Independent audit verifying zero synthetic correlations |
| [PHASE4_CORRECTIVE_HARDENING_REPORT.md](PHASE4_CORRECTIVE_HARDENING_REPORT.md) | Correlation hardening, migration `0004`, bounded timelines & retention |
| [PHASE5_COMPLETION_REPORT.md](PHASE5_COMPLETION_REPORT.md) | Phase 5: Exposure Replay Lab (Track A + Docker Track B) |
| [PHASE6_COMPLETION_REPORT.md](PHASE6_COMPLETION_REPORT.md) | Phase 6: Opt-in consent-gated Gemini Copilot & migration `0005` |
| [PHASE7_COMPLETION_REPORT.md](PHASE7_COMPLETION_REPORT.md) | Phase 7: React 19 glassmorphism migration & bundle hygiene |
| [BACKEND_CONNECTIVITY_RECOVERY_REPORT.md](BACKEND_CONNECTIVITY_RECOVERY_REPORT.md) | Alembic `0001`->`0005` recovery, SW live health probe & connectivity E2E |
| [REACT_EXTENSION_INTEGRATION_REPORT.md](REACT_EXTENSION_INTEGRATION_REPORT.md) | React side-panel MV3 integration, dev preview vs fail-closed production runtime |
| [REPOSITORY_CLEANUP_REPORT.md](REPOSITORY_CLEANUP_REPORT.md) | Git hygiene, `.gitignore`, README/docs consolidation & source audit |
| [README_SHOWCASE_COMPLETION_REPORT.md](README_SHOWCASE_COMPLETION_REPORT.md) | Technical showcase README, animated architecture GIF, UI screenshots & Mermaid diagrams |

