# TokenTrace 2.0 — System Architecture Specification

> **Status:** Phase 0 Corrected Baseline (Windows Host + PrivacyLENS-Style Docker Desktop Zeek)  
> **Architecture Style:** Local-first Modular Monolith (`Chrome MV3 Extension` + `Windows Python FastAPI Companion` + `SQLite` + `Docker Desktop Zeek Container`)

---

## 1. Design Philosophy & Mode Unification

- **Personal Mode (Default):** Runs 100% standalone inside the Chrome MV3 extension with zero Python, Docker, Zeek, or Gemini dependencies.
- **Developer Mode (Explicit Opt-In):** Uses the exact same deterministic browser detection engine and layers on: `IndexedDB` sanitized outbox + `chrome.alarms` batch uploader → Windows FastAPI companion → SQLite → Docker Zeek log streaming via `ZeekLogParser` → deterministic 4-tier correlation → Exposure Replay Lab → opt-in Gemini explanations.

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
- `application/`: Use cases (`ingest_browser_event`, `ingest_network_observations`, `correlate_evidence`, `request_ai_analysis`).
- `infrastructure/`: SQLite/SQLAlchemy 2 repos, Alembic migrations, `ZeekLogParser` streaming file adapter, Google GenAI adapter.
- `api/`: FastAPI routes (`127.0.0.1`), separate authentication paths for browser extension vs. network observation ingestion, Pydantic v2 validation.
- `workers/`: Bounded single-process `asyncio` tasks (log-mount polling/streaming with backoff, correlation sweeps, retention pruning).

---

## 4. Deterministic Cross-Layer Correlation Engine

Chrome `requestId` is never a Zeek `uid`. Correlation evaluates `capture_scope`, endpoint IP/port, hostname/DNS (`dns.log`), TLS SNI (`ssl.log`), HTTP host/method (`http.log`), and UTC timestamps (`±10s` baseline window, never sufficient alone):

| Level | Meaning |
|---|---|
| `Direct` | Genuine shared connection-level identifier (reserved for controlled lab setups) |
| `Corroborated` | Endpoint, destination host/DNS/SNI/IP/port, and timing consistently support linkage |
| `Contextual` | Nearby network activity within capture scope, but mapping is incomplete |
| `Uncorrelated` | No defensible relationship or traffic outside Docker `eth0` capture scope (e.g., unrouted Windows NIC traffic) |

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
