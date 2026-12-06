# TokenTrace 2.0 — System Architecture Specification

> **Status:** Phase 3 Complete (PrivacyLENS Docker Desktop Zeek 9.0.2 Integration + Hardened Streaming Parser + Sanitized Network Observations; Phase 4 Correlation & Phase 6 Gemini Not Yet Implemented)  
> **Architecture Style:** Local-first Modular Monolith (`Chrome MV3 Extension` + `Windows Python FastAPI Companion` + `SQLite` + `Docker Desktop Zeek Container`)

---

## 1. Design Philosophy & Mode Unification

- **Personal Mode (Default):** Runs 100% standalone inside the Chrome MV3 extension with zero Python, Docker, Zeek, IndexedDB outbox writes, or Gemini dependencies.
- **Developer Mode (Explicit Opt-In):** Uses the exact same deterministic browser detection engine (`lib/core.js`, `content/scanner.js`, `background/service-worker.js`) and layers on Phase 1–3 components: `lib/events.js` (`browser.exposure.observed` v1.0) + `lib/outbox.js` (IndexedDB `tokentrace_outbox_v2`) + `lib/uploader.js` (`createHttpCompanionTransport`) → `companion/src/tokentrace/` (`127.0.0.1:8765` FastAPI + SQLite/Alembic `0002_phase3_network_zeek`) + Docker Desktop pinned Zeek 9.0.2 sensor (`zeek/zeek@sha256:3e411089...`, `--network host`, `NET_ADMIN`/`NET_RAW`, `%LOCALAPPDATA%\TokenTrace\zeek\runs\<run_id>\logs`) → `ZeekLogParser` + `NetworkObservationIngestionService`. Phases 4–6 will add deterministic 4-tier correlation, Exposure Replay Lab, and opt-in Gemini explanations.

---

## 2. Four-Layer Architecture

```mermaid
flowchart TB
    subgraph L1["Layer 1: Data Sources & Capture"]
        BrowserSensor["Chrome MV3 Browser Sensor\n• Isolated storage scanner + HMAC-SHA-256 vault\n• Observe-only webRequest matching & exact-origin trust\n• Sanitized IndexedDB outbox + chrome.alarms uploader (Dev Mode)"]
        DockerZeek["Docker Desktop Zeek Container (PrivacyLENS Pattern)\n• zeek/zeek (--network host, cap_add: NET_ADMIN, NET_RAW)\n• -C -i eth0 local LogAscii::use_json=T\n• Writes rotated JSONL logs to dedicated bind mount"]
    end

    subgraph L2["Layer 2: Ingestion & Storage (Windows Host)"]
        Parser["ZeekLogParser Module (Python)\n• Streams /zeek/logs bind mount line-by-line\n• Strict allowlist, 1 MiB line cap, stable event_id\n• Separately authenticated internal ingestion pipeline"]
        FastAPI["Windows Python FastAPI Companion (127.0.0.1)\n• Browser pairing & Bearer auth + Origin/Host checks\n• Independent network-event authentication\n• Pydantic v2 validation & event_id idempotency"]
        SQLite[("SQLite + SQLAlchemy 2 + Alembic\n• Browser & Network Observations\n• Policies, Correlations, Incidents, AI, Audit")]
        DockerZeek --> Parser --> FastAPI --> SQLite
    end

    subgraph L3["Layer 3: Security Intelligence"]
        DetEngine["Deterministic Engine\n• Browser finding evaluation & destination trust\n• Network normalization & 4-tier correlation\n• Capture-scope honesty & unresolved factors"]
        Gemini["Optional Gemini Copilot (Opt-In)\n• Plain-language explanations & hypotheses\n• Pydantic validation + evidence ID verification"]
        SQLite <--> DetEngine
        DetEngine -->|"Sanitized preview + explicit consent"| Gemini
    end

    subgraph L4["Layer 4: Presentation"]
        PersonalUI["Personal Mode (Chrome Side Panel)"]
        DevUI["Developer Mode Views\n• Provenance, Zeek telemetry, correlation timeline\n• Exposure Replay Lab, policy revocation, exports"]
        BrowserSensor --> PersonalUI
        DetEngine --> DevUI
        Gemini --> DevUI
    end

    BrowserSensor -->|"127.0.0.1 batch POST"| FastAPI
```

---

## 3. Modular Monolith Boundaries (`companion/src/tokentrace/`)

No microservices, Redis, Kafka, Celery, Kubernetes, PostgreSQL, or Go backends.
Dependency rule: `api/` → `application/` → `domain/` ← `infrastructure/` (plus bounded `workers/`):
- `domain/`: Pure Python entities (`Observation`, `Finding`, `Correlation`, `Incident`, `DestinationPolicy`), deterministic correlation rules, retention rules.
- `application/`: Use cases (`ingest_browser_event`, `ingest_network_observations`, `correlate_evidence`, `ReplayLabService`, `GeminiCopilotService`).
- `infrastructure/`: SQLite/SQLAlchemy 2 repos, Alembic migrations (`0001`–`0005`), `ZeekLogParser` streaming file adapter, `GoogleGenAiClient` (`google-genai`, strictly bounded + scrubbed runtime env key lookup).
- `api/`: FastAPI routes (`127.0.0.1`), separate authentication paths for browser extension vs. network observation ingestion, Pydantic v2 validation.
- `workers/`: Bounded single-process `asyncio` tasks (log-mount polling/streaming with backoff, correlation sweeps, retention pruning).

---

## 4. Deterministic Cross-Layer Correlation Engine (Implemented in Phase 4)

Chrome `requestId` is never a Zeek `uid`. `CorrelationService` evaluates only genuine overlapping fields between `BrowserObservation`, `ZeekRun`, and `(run_id, zeek_uid)`-grouped `NetworkObservation` records within a bounded configurable window (`10s` default, `1..300s`): exact destination host (`http.hostname`, `ssl.server_name`, or DNS-resolved IP), `conn.log` destination port + `tcp` transport, scheme/method consistency (`http`/`https` + HTTP method), and `capture_scope`. Hostname equality alone and time proximity alone never produce `correlated`.

| Outcome | Meaning |
|---|---|
| `correlated` | Single `(run_id, zeek_uid)` group satisfies host, `conn.log` port/transport, scheme/method, and time-window checks with zero contradictions |
| `ambiguous` | 2+ `(run_id, zeek_uid)` groups satisfy all checks; all candidates retained without guessing |
| `insufficient_evidence` | Hostname-only or DNS-only agreement without `conn.log` port/transport corroboration, or unparseable destination |
| `outside_capture_scope` | Browser event falls outside Docker `eth0` capture visibility (`docker_visible_traffic` / `windows_host_outside_capture_scope`); never force-matched to unrelated Docker flows |
| `uncorrelated` | In-scope telemetry (`container_originated_traffic`) had no matching flow or same-host flows contradicted port/protocol/method |
| `network_telemetry_unavailable` | Zero Zeek network observations existed within the bounded time window |

---

## 5. Architecture Decision Records (ADRs)

- [ADR-001: Modular Monolith](../ADR/ADR-001-modular-monolith.md)
- [ADR-002: Python FastAPI Companion](../ADR/ADR-002-python-fastapi.md)
- [ADR-003: SQLite Local Storage](../ADR/ADR-003-sqlite-local-storage.md)
- [ADR-004: PrivacyLENS Docker Desktop Zeek Network Node](../ADR/ADR-004-docker-zeek-network-node.md)
- [ADR-005: BPF/libpcap and Zeek Capture Pipeline](../ADR/ADR-005-bpf-libpcap-zeek-capture.md)
- [ADR-006: IndexedDB Event Outbox and Batch Uploader](../ADR/ADR-006-indexeddb-event-outbox.md)
- [ADR-007: Gemini Opt-In Analysis](../ADR/ADR-007-gemini-opt-in.md)
- [ADR-008: Personal and Developer Modes](../ADR/ADR-008-personal-developer-modes.md)
