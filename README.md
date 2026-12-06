<div align="center">

<img src="docs/assets/readme/token-trace-logo.svg" alt="TokenTrace Logo" width="104" height="104" />

# TokenTrace 2.0

**Browser Security for Everyone. Deeper Security Intelligence for Developers.**

A privacy-first Chrome Manifest V3 extension and opt-in local investigation workbench that detects when browser-accessible credentials leave a monitored website to unapproved origins — keeping raw secrets, cookies, request bodies, and HMAC fingerprints strictly on your device.

[Quick Start](#21-installation) · [Architecture Diagram](#9-interconnected-master-architecture-diagram) · [UI Showcase](#4-actual-product-screenshots) · [Testing & Verification](#23-testing) · [Documentation Index](#26-documentation-index) · [Interactive Web Preview](https://tokentrace-sigma.vercel.app/)

---

### Live Architecture Showcase

<img src="docs/assets/readme/token-trace-architecture.gif" alt="TokenTrace 2.0 6-Stage Animated Architecture Flow" width="100%" />

*Illustrative architecture animation showing how TokenTrace progresses from Chrome MV3 detection through sanitized loopback persistence, independent Docker Zeek telemetry, conservative correlation, Replay Lab tracks, and optional consent-gated Gemini explanations.*

<details>
<summary><strong>View Static Architecture Diagram (Accessible Fallback)</strong></summary>

<br />

<img src="docs/assets/readme/token-trace-architecture-static.png" alt="TokenTrace 2.0 Static System Overview" width="100%" />

</details>

---

### Technology Stack Badges

![Chrome Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-E879A8?style=for-the-badge&logo=googlechrome&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-B93C78?style=for-the-badge&logo=react&logoColor=white)
![Vite 8](https://img.shields.io/badge/Vite-8-E879A8?style=for-the-badge&logo=vite&logoColor=white)
![JavaScript ESM](https://img.shields.io/badge/JavaScript-ESM-49283B?style=for-the-badge&logo=javascript&logoColor=white)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-B93C78?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Loopback%20API-E879A8?style=for-the-badge&logo=fastapi&logoColor=white)
![SQLite + Alembic](https://img.shields.io/badge/SQLite-Alembic%200005-49283B?style=for-the-badge&logo=sqlite&logoColor=white)
![SQLAlchemy 2](https://img.shields.io/badge/SQLAlchemy-2.x-91667E?style=for-the-badge)
![Docker Desktop](https://img.shields.io/badge/Docker-Desktop-B93C78?style=for-the-badge&logo=docker&logoColor=white)
![Zeek 9.0.2](https://img.shields.io/badge/Zeek-9.0.2%20Pinned-49283B?style=for-the-badge)
![Gemini Optional](https://img.shields.io/badge/Gemini-Opt--In%20Copilot-7C3AED?style=for-the-badge&logo=googlegemini&logoColor=white)

</div>

---

## 4. Actual Product Screenshots

Captured directly from the production React bundle (`dist/extension/ui/panel.html`) rendered in Chromium under TokenTrace's strict Manifest V3 CSP (`script-src 'self'; object-src 'self';`) with deterministic synthetic fixture data (`https://shop.example.local` -> `https://analytics.thirdparty.example`; zero real credentials or user data).

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/readme/token-trace-personal-mode.png">
        <img src="docs/assets/readme/token-trace-personal-mode.png" alt="TokenTrace Personal Mode React Side Panel" width="100%" />
      </a>
      <br />
      <strong>Personal Mode Dashboard</strong>
      <br />
      <sub>Standalone tab monitoring, ephemeral candidate count, expanded sanitized exposure alert, grounded next steps, and destination trust action.</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/readme/token-trace-developer-mode.png">
        <img src="docs/assets/readme/token-trace-developer-mode.png" alt="TokenTrace Developer Mode Investigation Timeline" width="100%" />
      </a>
      <br />
      <strong>Developer Mode &amp; Timeline</strong>
      <br />
      <sub>Connected loopback companion status, Zeek sensor readiness, and expanded correlation provenance preserving <code>outside_capture_scope</code> honesty.</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/readme/token-trace-investigation-lab.png">
        <img src="docs/assets/readme/token-trace-investigation-lab.png" alt="TokenTrace Exposure Replay Lab" width="100%" />
      </a>
      <br />
      <strong>Exposure Replay Lab</strong>
      <br />
      <sub>Two-track controlled verification separating Windows Chrome loopback replays (Track A) from Docker <code>eth0</code> Zeek replays (Track B).</sub>
    </td>
  </tr>
</table>

<br />

### Live Desktop Chrome Prototype (`http://127.0.0.1:4173` + Chrome Side Panel)

<div align="center">
  <a href="docs/assets/readme/token-trace-track-a-live-prototype.jpg">
    <img src="docs/assets/readme/token-trace-track-a-live-prototype.jpg" alt="Real Desktop Chrome running TokenTrace Track A Loopback Replay Lab at http://127.0.0.1:4173 alongside the live TokenTrace MV3 Side Panel" width="100%" />
  </a>
  <br />
  <sub>
    <strong>Actual Chrome Browser Capture:</strong> Left — Track A Loopback Victim (<code><a href="demo/server.mjs">demo/server.mjs</a></code> on <code>http://127.0.0.1:4173</code>) after running 6 synthetic exposure scenarios with <code>localStorage.access_token</code>; Right — live unpacked MV3 React side panel displaying <code>1 Candidate items hashed</code> and real-time <code>POST http://127.0.0.1:4174</code> exposure findings.
  </sub>
</div>

---

## 5. What Is TokenTrace?

**TokenTrace 2.0** is an open-source browser credential exposure detector paired with an optional local developer investigation stack:

1. **For everyday browser users (Personal Mode):** TokenTrace operates purely inside the Chrome Manifest V3 extension without needing Python, SQLite, Docker, or any API key. When explicitly enabled on an active HTTP(S) tab, it detects authentication-like values exposed in outbound requests to unapproved origins and explains each finding calmly.
2. **For security engineers and developers (Developer Mode):** Opting in unlocks an asynchronous IndexedDB outbox ([`lib/outbox.js`](lib/outbox.js)), an authenticated `127.0.0.1` loopback FastAPI companion ([`companion/`](companion/src/tokentrace/api/app.py)), SQLite persistence migrated through Alembic (`0005_phase6_ai_analyses`), pinned Docker Desktop Zeek `9.0.2` capture ([`network-sensor/`](network-sensor/docker-compose.yml)), a two-track Exposure Replay Lab ([`ReplayLabService`](companion/src/tokentrace/application/replay_lab_service.py)), and an optional consent-gated Gemini explanation copilot ([`GeminiCopilotService`](companion/src/tokentrace/application/gemini_copilot_service.py)).

---

## 6. The Problem

Modern web applications routinely place session credentials, JWTs, OAuth `access_token` / `refresh_token` pairs, and custom API keys inside JavaScript-accessible storage (`localStorage`, `sessionStorage`, or non-`HttpOnly` `document.cookie`). When third-party analytics scripts, misconfigured SDKs, or telemetry pipelines execute inside the page context, those tokens can be serialized into URL queries, form submissions, or JSON POST bodies sent to external origins.

Standard browser DevTools show raw requests without telling users which storage credential leaked, while enterprise network appliances either lack visibility into host TLS payloads or require routing sensitive browser secrets off the user's machine. TokenTrace bridges this visibility gap **locally**, matching reversible outbound encodings against ephemeral HMAC-SHA-256 fingerprints so raw tokens never touch disk or network telemetry.

---

## 7. Core Capabilities

- **Zero-Secret Fingerprinting Engine:** Generates ephemeral per-session HMAC-SHA-256 keys (`chrome.storage.session`) to fingerprint `auth_named`, `jwt_shaped`, and `high_entropy_candidate` secrets without persisting raw values or 64-hex digests ([`lib/core.js`](lib/core.js)).
- **Bounded Reversible Representation Matching:** Checks exact values plus up to `8` reversible variants (URL-encoded/decoded, Base64, Base64URL) across query params, token-like path segments, `formData`, and UTF-8 JSON/form/plain bodies (`<= 100 KiB`) ([`lib/core.js`](lib/core.js), [`content/scanner.js`](content/scanner.js)).
- **Pink Glassmorphism React MV3 Side Panel:** Accessible keyboard-navigable React 19 UI with CSS fallbacks (`@supports not (backdrop-filter: blur(18px))`), strict MV3 CSP compliance, singleton Chrome runtime bridge (`WeakMap`-deduplicated listeners), and fail-closed guard when opened outside an extension context ([`src/panel/App.jsx`](src/panel/App.jsx), [`extensionBridge.js`](src/panel/services/extensionBridge.js)).
- **Authenticated Loopback Companion & Retention:** Strict `127.0.0.1:8765` FastAPI backend validating `Host`, `Origin: chrome-extension://<id>`, `X-TokenTrace-Client`, one-time CLI pairing codes, and SHA-256-hashed session bearer tokens with automatic SQLite retention pruning (`30d` browser / `7d` network) ([`RetentionService`](companion/src/tokentrace/application/retention_service.py)).
- **Pinned Docker Desktop Zeek Sensor:** Runs container-isolated `zeek/zeek` (`9.0.2`, SHA-256 pinned) on `eth0`, streaming rotated JSON logs (`conn`, `dns`, `ssl`, `http`, `weird`) to a Windows-host Python parser ([`ZeekRunnerService`](companion/src/tokentrace/infrastructure/zeek/runner.py), [`ZeekLogParser`](companion/src/tokentrace/infrastructure/zeek/parser.py)).
- **Defensible Correlation & Replay Lab:** Separates browser observations from Docker `eth0` network observations and explicitly marks Windows-host Chrome traffic `outside_capture_scope` rather than fabricating false correlations ([`CorrelationService`](companion/src/tokentrace/application/correlation_service.py)).

---

## 8. Personal Mode vs Developer Mode

Both workspaces share the exact same deterministic browser detection core ([`lib/core.js`](lib/core.js) + [`content/scanner.js`](content/scanner.js) + [`background/service-worker.js`](background/service-worker.js)), while isolating privileges and dependencies:

| Dimension | Personal Mode (Default) | Developer Mode (Explicit Opt-In) |
|---|---|---|
| **Primary Audience** | Privacy-focused browser users | Security engineers, developers & reviewers |
| **External Dependencies** | None — 100% self-contained in Chrome MV3 | Optional Python companion, SQLite, Docker Zeek, optional Gemini |
| **Background Polling** | Zero companion/AI/Zeek requests during `TT_GET_STATE` | Queries live companion health (`/api/v1/health`) during `TT_GET_DEVELOPER_STATE` |
| **Outbox & Storage** | Only `tt_alerts` (`<=100`) & `tt_trusted_origins` in `chrome.storage.local` | Adds sanitized `<=16 KiB` envelopes in IndexedDB `tokentrace_outbox_v2` |
| **UI Features** | Monitoring control, candidate/finding counters, calm cards, Trust & Privacy Center | Companion pairing, Zeek sensor controls, Investigation Timeline, Replay Lab, AI Copilot |

---

## 9. Interconnected Master Architecture Diagram

```mermaid
flowchart TB
    ROOT["TOKENTRACE 2.0 LOCAL SECURITY PLATFORM"]

    ROOT --> BROWSER
    ROOT --> APP
    ROOT --> SENSOR

    subgraph BROWSER["A. Browser & Chrome MV3 Extension Layer"]
        direction TB
        REACT["React 19 Side Panel UI\nsrc/panel/App.jsx"]
        PM["Personal Mode\nPersonalDashboard + PrivacyCenter"]
        DM["Developer Mode Opt-In\nDeveloperDashboard + Subtabs"]
        BRIDGE["Extension Bridge\nsrc/panel/services/extensionBridge.js\nWeakMap Event Deduplication"]
        SW["MV3 Service Worker\nbackground/service-worker.js\n27 TT_* Handlers"]
        SCAN["Isolated Page Scanner\ncontent/scanner.js\nlocalStorage + sessionStorage + cookie"]
        ENGINE["Deterministic Core Engine\nlib/core.js\nClassify + Variants + WebRequest Match"]
        SESS["chrome.storage.session\n256-bit HMAC Key + Tab Vaults + Bearer Token"]
        LOCAL["chrome.storage.local\ntt_alerts + tt_trusted_origins + devMode"]
        OUTBOX["IndexedDB Outbox\nlib/outbox.js\ntokentrace_outbox_v2 <= 500 events"]

        REACT --> PM
        REACT --> DM
        PM --> BRIDGE
        DM --> BRIDGE
        BRIDGE -- "chrome.runtime.sendMessage TT_*" --> SW
        SW -- "Scripting Execute + HMAC Key" --> SCAN
        SCAN -- "64-hex Fingerprints + Safe Labels" --> SW
        SW -- "Inspect webRequest <= 100 KiB" --> ENGINE
        ENGINE -- "Compare Hashes" --> SESS
        SW -- "Persist Sanitized Alerts" --> LOCAL
        SW -- "Developer Mode Enqueue <= 16 KiB" --> OUTBOX
    end

    subgraph APP["B. Loopback Companion & Investigation Layer"]
        direction TB
        MW["Security Middleware\nHost 127.0.0.1:8765 + Chrome Origin\n+ 256 KiB Body Cap + Bearer Auth"]
        API["FastAPI Routers\nbrowser_events · companion · pairing\nnetwork_sensor · correlations · ai_copilot"]
        REPO["Repositories + RetentionService\n30d Browser / 7d Network TTL"]
        DB[("SQLite Database\ntokentrace.db\nAlembic Head 0005")]
        CORR["CorrelationService\nConservative Verdicts + Capture Scope"]
        TIMELINE["Investigation Timeline API\nSQL UNION ALL Provenance View"]
        LAB["Exposure Replay Lab\nTrack A Chrome vs Track B Docker"]

        MW --> API
        API --> REPO
        REPO --> DB
        DB --> CORR
        CORR --> TIMELINE
        API --> LAB
    end

    subgraph SENSOR["C. Docker Desktop Zeek 9.0.2 Network Sensor"]
        direction TB
        RUNNER["ZeekRunnerService\nContainer Lifecycle + Checkpoints"]
        ZEEK["Pinned Container zeek/zeek:9.0.2\neth0 Capture + NET_ADMIN / NET_RAW"]
        LOGS[("Shared Windows Log Dir\nconn · dns · ssl · http · weird JSON")]
        PARSER["Python ZeekLogParser\nNetwork Normalization"]

        RUNNER -- "Start/Stop Run" --> ZEEK
        ZEEK -- "Hourly Rotated ASCII JSON" --> LOGS
        LOGS -- "Stream Parse <= 1 MiB/line" --> PARSER
    end

    subgraph AI["D. Optional AI Copilot Branch"]
        direction TB
        PREV["Sanitized Preview Digest\npreview_digest + allowed_evidence_ids"]
        GATE{"Explicit User\nConsent Gate"}
        GEM["Google Gemini SDK\ngemini-3.5-flash-lite"]
        PVAL["Pydantic Re-Validation\nCitation + Non-Escalation Check"]

        PREV --> GATE
        GATE -- "Approved" --> GEM
        GEM --> PVAL
    end

    OUTBOX -- "POST /api/v1/browser-events/batch\nAuthorization Bearer + X-TokenTrace-Client" --> MW
    PARSER -- "network.*.observed\ncapture_scope: docker_visible_traffic" --> REPO
    TIMELINE -- "View Provenance via SW" --> SW
    LAB -- "Independent Sessions" --> SW
    CORR -. "Sanitized Metadata Only" .-> PREV
    PVAL -. "ai_analyses SQLite + Read-Only Explanation" .-> SW

    classDef boundary fill:#FFF1F6,stroke:#B93C78,stroke-width:2px,color:#49283B
    classDef optionalAi fill:#F5F3FF,stroke:#7C3AED,stroke-width:2px,stroke-dasharray:5 5,color:#49283B
    classDef storage fill:#FDF2F8,stroke:#E879A8,stroke-width:1.5px,color:#49283B
    class MW,CORR,GATE boundary
    class PREV,GEM,PVAL optionalAi
    class SESS,LOCAL,OUTBOX,DB,LOGS storage
```

<details>
<summary><strong>Additional Diagrams: Runtime Request Sequence &amp; Security Trust Boundaries</strong></summary>

### Runtime Communication Sequence

```mermaid
sequenceDiagram
    autonumber
    participant UI as React Side Panel
    participant SW as MV3 Service Worker
    participant IDB as IndexedDB Outbox
    participant API as FastAPI 127.0.0.1:8765
    participant DB as SQLite (Alembic 0005)
    participant AI as Gemini (Optional)

    UI->>SW: TT_GET_STATE / TT_GET_DEVELOPER_STATE
    SW-->>UI: Sanitized alerts + live companion/outbox status
    Note over UI,SW: Chrome onBeforeRequest matches HMAC hash -> saves alert

    alt Developer Mode Enabled & Paired
        SW->>IDB: Queue browser.exposure.observed (<= 16 KiB)
        SW->>API: POST /api/v1/browser-events/batch (Origin + Bearer)
        API->>DB: Idempotent insert into browser_observations
        UI->>SW: TT_RUN_CORRELATION / TT_GET_TIMELINE
        SW->>API: POST /api/v1/correlations/run
        API->>DB: Classify capture scope & persist verdict
        API-->>UI: Provenance timeline (no invented correlations)
    end

    opt User Requests AI Explanation
        UI->>SW: TT_PREVIEW_AI_ANALYSIS (browserEventId)
        SW->>API: POST /api/v1/ai/preview
        API-->>UI: Sanitized digest + allowed_evidence_ids
        UI->>SW: TT_RUN_AI_ANALYSIS (consentGranted = true, previewDigest)
        SW->>API: POST /api/v1/ai/analyze
        API->>AI: Prompt w/ <<UNTRUSTED_WIRE_DATA>> framing
        AI-->>API: Structured JSON interpretation
        API->>DB: Re-validate citations & non-escalation -> save ai_analyses
        API-->>UI: Read-only advisory explanation
    end
```

### Security & Trust Boundary Architecture

```mermaid
flowchart LR
    T1["Chrome Page DOM\nUntrusted Website JS\nRaw Tokens Present"] -- "ISOLATED World Scan\nHMAC-SHA-256 Only" --> T2["Chrome MV3 Extension\nsession: HMAC Key + Bearer\nlocal: Sanitized Metadata"]
    T2 -- "Strict Loopback 127.0.0.1\nHost + Chrome Origin + Bearer\nZero Raw Secrets / Bodies" --> T3["Python Companion Host\nSQLite 30d/7d Retention\nBind-Mounted Zeek Logs"]
    T3 -- "User Consent Digest Only\nRaw Credentials + Wire Headers\nNever Forwarded Unsanitized" --> T4["External Gemini API\ngemini-3.5-flash-lite\nOptional Opt-In"]

    style T1 fill:#FFF1F6,stroke:#9F2B56,stroke-width:2px,color:#49283B
    style T2 fill:#FDF2F8,stroke:#B93C78,stroke-width:2px,color:#49283B
    style T3 fill:#F8FAFC,stroke:#49283B,stroke-width:2px,color:#49283B
    style T4 fill:#F5F3FF,stroke:#7C3AED,stroke-width:2px,stroke-dasharray:5 5,color:#49283B
```

</details>

---

## 10. Architecture Deep Dives

TokenTrace keeps responsibilities strictly layered across unprivileged browser inspection, local API ingestion, isolated network observation, and optional external summarization. Click any subsystem section below (`11`–`17`) for source-verified implementation details.

---

## 11. Browser Detection Pipeline

<details>
<summary><strong>Inspect All 8 Stages of the Deterministic Browser Exposure Pipeline</strong></summary>

1. **Candidate Discovery ([`content/scanner.js`](content/scanner.js)):** Runs strictly inside the top frame (`window.top === window`) in Chrome's `ISOLATED` content-script world when the user starts monitoring. Reads up to `MAX_STORAGE_ITEMS = 500` keys from `localStorage`/`sessionStorage` and up to `MAX_COOKIE_ITEMS = 200` JS-readable `document.cookie` pairs (`<= 100` candidates registered per scan).
2. **Candidate Classification ([`lib/core.js`](lib/core.js) -> `classifyCredentialCandidate`):** Accepts strings between `12` and `MAX_VALUE_LENGTH = 8192` chars matching `auth_named` keys (e.g. `access_token`, `refresh_token`, `jwt`, `session_id`, `bearer`, `sid`), `jwt_shaped` 3-segment base64url strings, or `high_entropy_candidate` tokens (`>= 32` chars, Shannon entropy `>= 3.5`, `>= 12` unique characters).
3. **Normalized Bounded Variants (`valueVariants`):** Generates up to `MAX_VARIANTS_PER_VALUE = 8` reversible representations: raw value, URL-encoded/decoded, Base64-encoded/decoded, and Base64URL-encoded/decoded (ignoring invalid UTF-8 or control-byte artifacts).
4. **Ephemeral HMAC Fingerprinting (`fingerprint` + `chrome.storage.session`):** Computes lowercase `64`-character hex HMAC-SHA-256 hashes using a non-extractable session key stored per browser launch (`tt_hmac_key_b64`). Raw token strings never enter extension persistent storage.
5. **Observe-Only Outbound Extraction ([`background/service-worker.js`](background/service-worker.js) -> `inspectRequest`):** Listens via `chrome.webRequest.onBeforeRequest` on top-level/attributed HTTP(S) requests (`tabId >= 0`, `frameId === 0`), inspecting URL query params, token-like URL paths, `requestBody.formData`, and raw bodies up to `MAX_RAW_BODY_BYTES = 100 * 1024` bytes (`<= 250` candidates/request, JSON parsed up to `MAX_JSON_DEPTH = 6`, malformed/binary payloads skipped cleanly).
6. **Exact Matching & Exact-Origin Trust Evaluation (`normalizeExactOrigin`):** Compares candidate HMAC digests against the active tab's ephemeral vault (isolated per `tabId` + exact scheme/host/port origin), then suppresses same-origin requests and user-approved destinations in `tt_trusted_origins`.
7. **Sanitized Alert & Event Construction ([`lib/events.js`](lib/events.js) -> `buildBrowserExposureEvent`):** Strips paths, query parameters, bodies, cookies, and 64-hex digests; maps storage keys to safe enums (`safeSourceLabel`: e.g. `access_token`, `jwt`, `high_entropy_value`); and validates against [`browser-exposure.v1.schema.json`](shared/contracts/browser-exposure.v1.schema.json) (`MAX_EVENT_BYTES = 16 KiB`).
8. **Optional Developer Outbox Queueing ([`lib/outbox.js`](lib/outbox.js) + [`lib/uploader.js`](lib/uploader.js)):** Only when Developer Mode is opted in (`tt_developer_mode.enabled === true`), enqueues events into IndexedDB `tokentrace_outbox_v2` (capped at `500` events, `7`-day retention, exponential backoff + `chrome.alarms` flush).

</details>

---

## 12. Companion & Persistence

<details>
<summary><strong>Loopback Security, Pairing Lifecycle, SQLite Schema &amp; Retention Rules</strong></summary>

- **Strict Loopback Process (`127.0.0.1:8765`):** [`CompanionSettings`](companion/src/tokentrace/config.py) rejects any bind address outside `127.0.0.1`. Middleware layers in [`companion/src/tokentrace/api/app.py`](companion/src/tokentrace/api/app.py) enforce `HostValidationMiddleware`, `OriginValidationMiddleware` (only allowing `chrome-extension://<configured_id>` + `X-TokenTrace-Client`), and `RequestBodyLimitMiddleware` (`256 KiB` batch ceiling).
- **One-Time CLI Pairing (`XXXX-XXXX`):** [`PairingService`](companion/src/tokentrace/application/pairing_service.py) issues a single-use pairing code with a `180s` TTL and `5`-attempt cap, exchanging it for an `8`-hour session bearer token stored **only** in Chrome's volatile `chrome.storage.session` (`tt_companion_session`) and SHA-256 hashed inside SQLite.
- **SQLite + Alembic Migrations (`0001`–`0005`):** Default storage resides at `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` via SQLAlchemy 2 models ([`models.py`](companion/src/tokentrace/infrastructure/persistence/models.py)):
  - `0001_initial_phase2_schema`: Pairing challenges, sessions, browser observations, metadata.
  - `0002_phase3_network_zeek`: Zeek runs, log parsing checkpoints, network observations.
  - `0003_phase4_correlations`: Cross-layer exposure correlations & candidate provenance.
  - `0004_phase4_hardening`: Timeline performance indexes & evidence lifecycle columns.
  - `0005_phase6_ai_analyses`: Sanitized Gemini Copilot analysis persistence (`ai_analyses`).
- **Automated Retention ([`RetentionService`](companion/src/tokentrace/application/retention_service.py)):** Defaults to `30` days for browser observations & Zeek run metadata and `7` days for network observations, expiring correlation references cleanly rather than leaving dangling foreign keys (`evidence_status: "source_expired"`).

</details>

---

## 13. Zeek Network Sensor

<details>
<summary><strong>Docker Desktop Zeek 9.0.2 Pipeline &amp; Capture-Scope Boundaries</strong></summary>

- **Pinned Immutable Image:** Configured via [`network-sensor/docker-compose.yml`](network-sensor/docker-compose.yml) and [`schemas.py`](companion/src/tokentrace/infrastructure/zeek/schemas.py) using `zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366` (Zeek `9.0.2`) with minimal capabilities (`NET_ADMIN`, `NET_RAW`), `1` max concurrent managed container (`tokentrace-zeek-*`), and read-only policy script [`tokentrace.zeek`](network-sensor/zeek/tokentrace.zeek).
- **Streaming Bind-Mount Ingestion:** Zeek writes hourly rotated ASCII JSON logs (`conn.log`, `dns.log`, `ssl.log`, `http.log`, `weird.log`) without logging HTTP bodies or full URIs; [`ZeekLogParser`](companion/src/tokentrace/infrastructure/zeek/parser.py) streams lines (`<= 1 MiB/line`, `<= 250,000` observations/run, `<= 512 MiB` logs/run) with byte-offset/inode checkpoint recovery into `network_observations`.
- **Explicit Scope Honesty on Windows + Docker Desktop:** Zeek listens on the container Linux VM `eth0` interface (`capture_scope = "docker_visible_traffic"`). Ordinary Windows Chrome browser traffic to `127.0.0.1` or external hosts does **not** pass through Docker `eth0`, and TokenTrace explicitly states that limitation rather than claiming host-wide packet capture.

</details>

---

## 14. Correlation & Investigation

<details>
<summary><strong>Conservative Correlation Verdicts &amp; Bounded Provenance Timeline</strong></summary>

[`CorrelationService`](companion/src/tokentrace/application/correlation_service.py) refuses to invent cross-source correlations from weak heuristics:
- Hostname-only or timestamp-only overlap is **never** sufficient to emit `correlated`.
- All six enum outcomes in [`correlation.py`](companion/src/tokentrace/domain/events/correlation.py) represent exact empirical states:
  - `correlated`: Verifiable shared network identity inside matching capture scope (`<= 10s` default window).
  - `outside_capture_scope`: Browser observation occurred on Windows Chrome outside Docker `eth0`.
  - `insufficient_evidence`: Overlapping candidate flows lacked shared identity metadata.
  - `ambiguous`: Multiple incompatible or truncated candidate runs (`MAX_CANDIDATE_RUN_IDS = 20`, `MAX_CANDIDATE_ZEEK_UIDS = 20`, `MAX_CANDIDATE_NETWORK_EVENT_IDS = 50`).
  - `uncorrelated`: Evaluated within capture scope with zero compatible network matches.
  - `network_telemetry_unavailable`: No active Zeek observations existed for the window.
- Timeline pagination uses bounded indexed `UNION ALL` SQL queries (`MAX_TIMELINE_LIMIT = 200`, `MAX_TIMELINE_RANGE_DAYS = 31`, `MAX_TIMELINE_OFFSET = 10000`).

</details>

---

## 15. Exposure Replay Lab

<details>
<summary><strong>Two Independent Controlled Test Tracks (Track A Browser vs. Track B Docker)</strong></summary>

[`ReplayLabService`](companion/src/tokentrace/application/replay_lab_service.py) + [`demo/server.mjs`](demo/server.mjs) separate testing cleanly into two non-overlapping verification tracks:
- **Track A (Windows Chrome Loopback):** Serves synthetic canary tokens at `http://127.0.0.1:4173` and sends controlled leak scenarios (Query, JSON, Form, Base64, Path, CORS preflight, plus negative controls like `> 100 KiB` binary and malformed JSON) to a metadata-only receiver at `http://127.0.0.1:4174`.
- **Track B (Docker Container Traffic):** Spawns an ephemeral test container generating controlled `http_get_post_dns`, `http_get`, or `http_post` traffic (`10–120s`) directly across Docker `eth0` into pinned Zeek `9.0.2`, then cleans up containers deterministically.
- **Session Separation:** Any `lab_session_id` groups lab UI runs for readability only — it **never** causes Track A browser exposures to falsely correlate with Track B Docker traffic (`cross_source_correlation_verified: false` unless shared identity truly exists).

</details>

---

## 16. AI Copilot

<details>
<summary><strong>Opt-In Sanitized Gemini Interpretation Architecture</strong></summary>

- **Off &amp; Safe by Default:** Disabled unless `TOKENTRACE_GEMINI_ENABLED=true` and `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) is present on the companion host. Missing configuration leaves Personal Mode, Zeek, and Replay Lab 100% functional while still supporting local previews (`POST /api/v1/ai/preview`) and reading historical analyses (`GET /api/v1/ai/analyses`).
- **Two-Step Explicit Consent + Digest Binding:** Chrome (`TT_PREVIEW_AI_ANALYSIS` -> review -> `TT_RUN_AI_ANALYSIS`) requires sending the exact SHA-256 `preview_digest` computed from the sanitized evidence payload (`deterministic_outcome`, `capture_scope`, `allowed_evidence_ids`, wrapped `<<UNTRUSTED_WIRE_DATA:...>>` hostnames).
- **Guardrails in [`GeminiCopilotService`](companion/src/tokentrace/application/gemini_copilot_service.py):** Default model `gemini-3.5-flash-lite` (`15s` timeout, `1` retry, `10` RPM limit, `2000` char output cap). Returned JSON undergoes strict Pydantic validation verifying every entry in `cited_evidence_ids` matches `allowed_evidence_ids` verbatim and blocks the model from escalating non-correlated outcomes to `confirmed_exfiltration_candidate`.

</details>

---

## 17. Privacy & Security Architecture

- **No Raw Secret Persistence:** Raw tokens, `document.cookie` values, request bodies, full URLs with queries/fragments, `Authorization` headers, pairing codes, and API keys are never persisted to `chrome.storage.local`, IndexedDB, SQLite, or logs.
- **Permission Minimization ([`manifest.json`](manifest.json)):** Declares zero static `host_permissions`. Broad `http://*/*`, `https://*/*`, and companion `http://127.0.0.1/*` access remain inside `optional_host_permissions` and are requested strictly on user click. Revoking HTTP(S) permission immediately unregisters `webRequest` listeners and clears ephemeral session vaults.
- **Zero-Trust Wire Framing & CSP:** Extension pages enforce `Content-Security-Policy: script-src 'self'; object-src 'self';` with zero `innerHTML`, `dangerouslySetInnerHTML`, `eval`, or remote CDN assets.
- **Memory & API Caveat:** Standard JavaScript runtimes cannot guarantee physical memory zeroization of transient strings during active scanning; session HMAC keys reset automatically on extension reload or browser restart.

---

## 18. Feature Matrix

| Capability | Personal Mode | Developer Mode | Implementation Status |
|---|---|---|---|
| Browser storage & cookie scanning | Yes | Yes | Implemented ([`content/scanner.js`](content/scanner.js)) |
| Ephemeral HMAC-SHA-256 outbound matching | Yes | Yes | Implemented ([`lib/core.js`](lib/core.js)) |
| Expanded exposure cards & trusted origins UI | Yes | Yes | Implemented ([`PersonalDashboard.jsx`](src/panel/personal/PersonalDashboard.jsx), [`PrivacyCenter.jsx`](src/panel/personal/PrivacyCenter.jsx)) |
| Zero external backend / AI dependencies | Required | Optional | Verified standalone isolation |
| IndexedDB outbox & `chrome.alarms` upload | No | Yes (opt-in) | Implemented ([`lib/outbox.js`](lib/outbox.js), [`lib/uploader.js`](lib/uploader.js)) |
| Authenticated `127.0.0.1:8765` FastAPI + SQLite | No | Optional | Implemented ([`companion/`](companion/src/tokentrace/api/app.py)) |
| Pinned Docker Desktop Zeek `9.0.2` telemetry | No | Optional | Implemented (`docker_visible_traffic` scope) |
| Cross-source correlation & timeline | No | Yes | Implemented ([`CorrelationService`](companion/src/tokentrace/application/correlation_service.py)) |
| Exposure Replay Lab (Track A + Track B) | No | Yes | Implemented ([`ReplayLab.jsx`](src/panel/developer/ReplayLab.jsx)) |
| Opt-in Gemini Copilot (`gemini-3.5-flash-lite`) | No | Optional | Implemented ([`AICopilot.jsx`](src/panel/developer/AICopilot.jsx)) |
| Windows-host Chrome traffic via Docker Zeek | No | No | Deferred / Out of Windows Docker `eth0` scope |

---

## 19. Repository Structure

<details>
<summary><strong>Explore Complete Annotated Repository Tree (Click to Expand)</strong></summary>

```text
TokenTrace/
├── manifest.json                               # Chrome MV3 manifest (sidePanel, optional_host_permissions, strict CSP)
├── package.json                                # Node scripts: dev, build, build:vercel, test:react, test, demo
├── vite.config.js                              # Compiles src/panel/ -> dist/extension/ and copies MV3 runtime assets
├── vite.vercel.config.js                       # Compiles src/web/ -> dist/vercel/ for static web preview hosting
├── vitest.config.js                            # JSDOM Vitest configuration for React component/bridge tests
├── vercel.json                                 # Static Vercel showcase build & SPA routing headers
├── .env.example                                # Sanitized companion/Gemini environment template
├── CONTRIBUTING.md                             # Security invariants & pre-PR verification rules
│
├── background/
│   └── service-worker.js                       # MV3 coordinator: WebRequest inspection, HMAC vaults, outbox & 27 TT_* handlers
├── content/
│   └── scanner.js                              # Top-frame ISOLATED-world storage/cookie scanner
├── lib/
│   ├── core.js                                 # Shared classifier, bounded variants (<=8), request parser & origin trust check
│   ├── events.js                               # Sanitized browser.exposure.observed envelope builder & key-exclusion validator
│   ├── outbox.js                               # IndexedDB persistent Developer Mode queue (max 500 events, 7d TTL)
│   └── uploader.js                             # Authenticated batch HTTP uploader & lease/ack reconciliation
│
├── src/
│   ├── panel/                                  # Production React 19 Chrome Extension side panel application
│   │   ├── App.jsx                             # Root router, Personal/Developer switch & fail-closed runtime guard
│   │   ├── personal/                           # PersonalDashboard.jsx, PrivacyCenter.jsx
│   │   ├── developer/                          # Lazy DeveloperDashboard, CompanionPanel, SensorPanel, Timeline, ReplayLab, AICopilot
│   │   ├── components/                         # GlassCard, AppHeader, ModeSwitcher, ExposureCard, FeedbackStates, ErrorBoundary
│   │   ├── hooks/                              # useDashboardData, useCompanion, useTimeline, useLab, useAICopilot
│   │   ├── services/                           # extensionBridge.js (WeakMap listener singleton), dataAdapter.js
│   │   └── styles/                             # tokens.css, global.css, components.css, animations.css, responsive.css
│   └── web/                                    # Dedicated static Vercel interactive web showcase (WebShowcaseApp.jsx)
│
├── ui/
│   ├── panel-helpers.js                        # Shared pure formatting utilities used by React UI & MV3 worker
│   └── panel.{html,js,css}                     # Legacy v0.1 panel retained for Phase 1–6 backward regression tests
│
├── companion/                                  # Python 3.12+ FastAPI Companion Package (tokentrace-companion v2.0.0)
│   ├── pyproject.toml                          # Package manifest & pytest config
│   ├── alembic.ini                             # Alembic SQLite migration config
│   ├── src/tokentrace/
│   │   ├── config.py                           # Loopback host, Chrome extension ID & Gemini env configuration
│   │   ├── api/                                # FastAPI factory, Host/Origin/limit middleware, bearer auth & 7 route modules
│   │   ├── application/                        # CorrelationService, ReplayLabService, GeminiCopilotService, Retention, Pairing
│   │   ├── domain/                             # Canonical Pydantic event models & validation rules
│   │   ├── infrastructure/persistence/         # SQLAlchemy models, repositories & Alembic migrations 0001..0005
│   │   ├── infrastructure/zeek/                # DockerClient, ZeekRunnerService, streaming ZeekLogParser & schemas
│   │   ├── infrastructure/gemini/              # Google GenAI SDK wrapper & key scrubbing
│   │   └── cli/main.py                         # CLI commands: companion, db, data, sensor, correlate, lab, ai
│   └── tests/                                  # 17 Python test modules covering auth, Zeek, correlation, lab & Gemini
│
├── network-sensor/
│   ├── docker-compose.yml                      # Pinned zeek/zeek@sha256 container definition
│   └── zeek/tokentrace.zeek                    # JSON ASCII logging script (metadata-only, hourly rotation)
│
├── shared/contracts/                           # 8 Draft 2020-12 JSON schemas (browser, network, correlation, ai)
├── demo/server.mjs                             # Loopback Track A victim (127.0.0.1:4173) & metadata-only receiver (127.0.0.1:4174)
├── tests/                                      # JS/Node unit, lifecycle, outbox, companion, E2E connectivity & React Vitest suites
└── docs/                                       # Architecture, Setup, Development, Troubleshooting, ADRs 001–008 & v2 Phase Reports
```

</details>

---

## 20. Tech Stack

- **Browser Extension & UI:** Chrome MV3 (`activeTab`, `storage`, `scripting`, `webRequest`, `sidePanel`, `alarms`), React `19`, React DOM `19`, Vite `8`, Lucide React, CSS3 Custom Properties.
- **Companion Backend:** Python `3.12+` (`3.13` verified), FastAPI, Uvicorn, Pydantic v2, SQLAlchemy `2`, Alembic (`0001`–`0005`), SQLite.
- **Network Intelligence:** Docker Desktop + pinned `zeek/zeek` (`9.0.2`), Python streaming `ZeekLogParser`.
- **Optional AI Copilot:** `google-genai` SDK (`gemini-3.5-flash-lite`) with JSON schema & evidence citation verification.
- **Verification Tooling:** Node.js `node --test`, Vitest + React Testing Library + JSDOM, `pytest` + `httpx` + `jsonschema`, Playwright Core.

---

## 21. Installation

### Prerequisites
- **Git**
- **Google Chrome `116+`**
- **Node.js `20+`** (`v26` verified) + `npm`
- **Python `3.12+`** (`v3.13` verified; needed for Developer Mode companion)
- **Docker Desktop** *(optional — required only for live Zeek `9.0.2` capture & Replay Lab Track B)*

### Step 1 — Clone Repository & Select Branch
```powershell
git clone https://github.com/AryanMohite0/TokenTrace.git
cd TokenTrace
git checkout v2-dev
```

### Step 2 — Install Frontend Dependencies & Build Chrome Extension
From the repository root (`TokenTrace/`):
```powershell
npm install
npm run build
```
Verify `dist\extension\manifest.json` and `dist\extension\ui\panel.html` exist.

### Step 3 — Install Python Companion & Upgrade SQLite Schema
From the repository root (`TokenTrace/`):
```powershell
python -m venv companion\.venv
companion\.venv\Scripts\python.exe -m pip install -e "companion[dev]"

Push-Location companion
.\.venv\Scripts\python.exe -m tokentrace.cli.main db status
.\.venv\Scripts\python.exe -m tokentrace.cli.main db upgrade
Pop-Location
```
Confirm `db status` prints `"upgraded": true` and `"current_heads": ["0005_phase6_ai_analyses"]`.

### Step 4 — Verify Docker Desktop & Zeek Image Readiness (Optional)
Start Docker Desktop first, then from the repository root run:
```powershell
Push-Location companion
.\.venv\Scripts\python.exe -m tokentrace.cli.main sensor check
Pop-Location
```

### Step 5 — Optional Environment Variables (Gemini Copilot)
Refer to [`.env.example`](.env.example). Gemini remains **disabled by default** without affecting Personal Mode, Zeek, or Replay Lab:
```powershell
# Set in the companion terminal before starting if enabling AI explanations
$env:TOKENTRACE_GEMINI_ENABLED = "true"
$env:GEMINI_API_KEY = "<your-gemini-api-key>"
```

---

## 22. Running & Verifying Locally (Complete Step-by-Step Runbook)

Use separate terminals for long-running servers (or run **Phase A** alone for standalone Personal Mode).

### Phase A — Load & Verify Personal Mode + Track A Lab (`http://127.0.0.1:4173/`)

1. **Load the unpacked extension in Chrome:**
   - Open `chrome://extensions`, toggle **Developer mode** ON, click **Load unpacked**, and select `<repo-root>\dist\extension`.
   - Copy the **32-character Extension ID** shown on the TokenTrace card (needed in Phase B).
2. **Start the dual loopback demo servers (Terminal 1, from repo root):**
   ```powershell
   npm run demo
   ```
   - Starts Victim page at `http://127.0.0.1:4173` (writes synthetic credential `DEMO_DUMMY_TOKEN` into `localStorage.access_token`) and Metadata-Only Receiver at `http://127.0.0.1:4174` (override via `TOKENTRACE_VICTIM_PORT` / `TOKENTRACE_RECEIVER_PORT` if busy).
3. **Open `http://127.0.0.1:4173/` and enable monitoring:**
   - Open `http://127.0.0.1:4173/` in Chrome, click the **TokenTrace** toolbar icon ([`src/panel/App.jsx`](src/panel/App.jsx)), click **Enable monitoring** (`TT_START_MONITORING`), and accept Chrome's website permission prompt.
   - [`content/scanner.js`](content/scanner.js) scans `localStorage.access_token`, hashes it via the session HMAC-SHA-256 key (`chrome.storage.session`), and updates the side panel to **`1 Candidate items hashed (this tab)`**.
4. **Execute positive & negative scenarios on `http://127.0.0.1:4173/` and verify:**
   Click **Run Track A replay sequence** or individual scenario buttons, then verify expected results inside the Chrome side panel:

| Button on `127.0.0.1:4173` | Request Sent to `127.0.0.1:4174/collect` | Expected Result in Side Panel | Implementation Layer |
|---|---|---|---|
| **Query exposure (`P1`)** | `GET` w/ `?token=...` | **`HIGH PRIORITY` finding** (`exact_hmac_fingerprint`) | [`lib/core.js`](lib/core.js) URL parser |
| **JSON body exposure (`P2`)** | `POST` nested JSON `{ nested: { session } }` | **`HIGH PRIORITY` finding** | [`background/service-worker.js`](background/service-worker.js) `inspectRequest` |
| **Form body exposure (`P3`)** | `POST` `application/x-www-form-urlencoded` | **`HIGH PRIORITY` finding** | `requestBody.formData` / raw form extraction |
| **Base64 exposure** | `POST` JSON w/ `btoa(token)` | **`HIGH PRIORITY` finding** | Reversible bounded Base64 variant matching |
| **Path segment exposure** | `GET /collect/<base64url>` | **`HIGH PRIORITY` finding** | Token-like path segment + Base64URL match |
| **CORS preflight + POST** | `OPTIONS` + `POST` custom header | **`HIGH PRIORITY` finding** | Pre-flighted cross-port attribution check |
| **Run Track A replay sequence** | Runs all 6 above (`labSessionId` bar updates) | **`6` findings per sequence run** | Full Track A browser replay suite |
| **Negative Controls (`P4`, `P5`, `P8`, `P9`)** | `100 KiB + 1 B` binary, benign telemetry, 1-char-changed token, malformed JSON | **`0` new findings & `0` crashes** | Bounds (`MAX_RAW_BODY_BYTES`) & exact HMAC check |

5. **Verify destination trust suppression & revocation:**
   - Click **Details** on any finding card -> **Mark destination trusted for this site** (`http://127.0.0.1:4174`), then re-click **Query exposure (`P1`)** to confirm duplicate alerts are suppressed (manage or revoke trust anytime inside **Privacy & trust**).

### Phase B — Connect Developer Mode, FastAPI Companion, Zeek & Replay Lab

1. **Start the loopback companion backend (Terminal 2, from `companion/`):**
   ```powershell
   cd companion
   .\.venv\Scripts\python.exe -m tokentrace.cli.main companion start --extension-id <YOUR_32_CHAR_EXTENSION_ID>
   ```
   - Note the printed **One-time Pairing Code** (`XXXX-XXXX`, valid `180s`). Leave this terminal open.
2. **Verify companion HTTP health (Terminal 3, optional quick check):**
   ```powershell
   Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/api/v1/health | Select-Object -ExpandProperty Content
   ```
   Expected: `{"status":"ok",...,"database_ready":true,"pairing_available":true}`.
3. **Opt in & pair inside Chrome Developer Mode:**
   - Switch the side panel from **Personal** to **Developer**, click to opt into Developer Mode, enter `XXXX-XXXX` in **Companion & Zeek** -> click **Pair**, and accept Chrome's `http://127.0.0.1/*` prompt.
   - Trigger another Track A replay (`P1`) on `127.0.0.1:4173` and verify IndexedDB outbox uploads cleanly to SQLite.
4. **Verify Timeline & Conservative Correlation:**
   - Open **Timeline** -> click **Run correlation** -> click **Load timeline** -> click **View provenance** to inspect exact `outside_capture_scope` provenance (`Host Chrome traffic does not pass through Docker eth0 capture`).
5. **Verify Docker Zeek Sensor & Track B Replay Lab *(requires Docker Desktop)*:**
   - Open **Companion & Zeek** to check Docker `29.9.2` / Zeek `9.0.2` readiness (or start/stop live `eth0` capture).
   - Open **Replay Lab** -> click **Refresh** -> choose `HTTP GET/POST + DNS (example.com)` -> click **Run Docker replay** to verify independent Track B observations -> click **Cleanup lab containers** afterward.
6. **Verify Opt-In Gemini Copilot *(if Step 5 env vars were set)*:**
   - Open **AI Copilot** -> select a browser exposure -> **Preview sanitized evidence** -> review `allowed_evidence_ids` & digest -> **Approve & ask Gemini**.

### Phase C — Preview UI Outside Chrome & Run Automated Suites

From the repository root (`TokenTrace/`):
```powershell
# Production extension build + 96 JS/E2E connectivity tests + 5 React Vitest tests
npm test

# Full Python backend, Alembic 0005, live Docker Zeek & mocked Gemini test suite (42 tests)
companion\.venv\Scripts\python.exe -m compileall -q companion\src
companion\.venv\Scripts\python.exe -m pytest -v companion\tests

# Optional offline UI layout preview server at http://localhost:5173/ (DEV PREVIEW only)
npm run dev
```

---

## 23. Testing

| Verification Suite | Command | Latest Observed Result | Scope & Honesty Notes |
|---|---|---|---|
| **JS / Node & E2E Connectivity** | `npm test` | **PASS** (`96 / 96` Node/E2E) | Covers core classification, WebRequest extraction, MV3 lifecycle, IndexedDB outbox, live FastAPI + Alembic `0005` SQLite E2E (`connectivity.e2e.test.mjs`), and built `dist/extension` CSP checks ([`release.test.mjs`](tests/release.test.mjs)) |
| **React UI & Bridge Suite** | `npm run test:react` | **PASS** (`5 / 5` Vitest) | JSDOM + Testing Library w/ mocked `chrome.*` APIs: Personal/Developer isolation, trust revocation, Zeek error states, AI consent & saved analyses, ErrorBoundary & listener deduplication |
| **Production Bundle Builds** | `npm run build` & `npm run build:vercel` | **PASS** | Compiles `dist/extension/` (`ui/panel.html` + relative assets) & `dist/vercel/` without inline scripts or remote CDNs |
| **Python Backend + Live Zeek** | `companion\.venv\Scripts\python.exe -m pytest -v companion\tests` | **PASS** (`42 / 42`) | Includes live Docker Desktop + Zeek `9.0.2` capture & Track B replay; Gemini tests use mocked providers & offline degradation assertions |
| **Python Bytecode Check** | `companion\.venv\Scripts\python.exe -m compileall -q companion\src` | **PASS** (`exit 0`) | Syntax check across all Python companion packages |
| **JSON Contract Schemas** | `Draft202012Validator` (`shared/contracts/*.json`) | **PASS** (`8 / 8` schemas valid) | Validates browser, network, correlation & AI analysis contracts |
| **Interactive Chrome Unpacked** | `chrome://extensions` manual load | **Manual Human Step** | Desktop Chrome `158` blocks CLI `--load-extension`; production React bundle rendered & verified in Chromium `158` under strict MV3 CSP (`0` console/page errors) |

*(Note: No GitHub Actions CI workflow is currently configured in `.github/`; all verification results above reflect direct local test runs on `v2-dev`.)*

---

## 24. Limitations

TokenTrace treats architectural transparency as a security feature:
- **`HttpOnly` Cookies & Request Headers:** Content scripts cannot read `HttpOnly` cookies, and ordinary non-blocking `webRequest.onBeforeRequest` listeners do not capture `Authorization` or browser-managed `Cookie` headers.
- **Unsupported Channels & Oversized Payloads:** WebSockets, WebRTC data channels, binary/file uploads, malformed JSON/UTF-8 payloads, iframes (`frameId !== 0`), and raw bodies `> 100 KiB` (`MAX_RAW_BODY_BYTES`) are skipped without partial prefix matching.
- **Windows Host Traffic vs. Docker Zeek `eth0`:** Docker Desktop runs Zeek inside a Linux VM network namespace (`eth0`). Ordinary Windows Chrome requests do not traverse Docker `eth0` and are explicitly classified `outside_capture_scope`.
- **Detection vs. Exploitation Proof:** An exposure alert records observed outbound fingerprint transmission — never whether the destination stored, validated, or replayed the credential.
- **External AI Availability:** Gemini requires manual opt-in and a host API key (`GEMINI_API_KEY`); when unconfigured or offline, AI status degrades safely while deterministic security features keep working.

---

## 25. Roadmap

Derived directly from [`docs/v2/IMPLEMENTATION_ROADMAP.md`](docs/v2/IMPLEMENTATION_ROADMAP.md):

| Phase | Milestone | Status | Completion Report |
|---|---|---|---|
| **Phase 0** | Architecture specs, ADRs, PrivacyLENS Docker feasibility | Done | [`PHASE0_COMPLETION_REPORT.md`](docs/v2/PHASE0_COMPLETION_REPORT.md) |
| **Phase 1** | Event contract `browser-exposure.v1`, IndexedDB outbox & uploader | Done (Automated Verified) | [`PHASE1_COMPLETION_REPORT.md`](docs/v2/PHASE1_COMPLETION_REPORT.md) |
| **Phase 2** | Loopback FastAPI companion, SQLite `0001`, pairing & `tokentrace` CLI | Done (Live Uvicorn Verified) | [`PHASE2_COMPLETION_REPORT.md`](docs/v2/PHASE2_COMPLETION_REPORT.md) |
| **Phase 3** | Pinned Docker Desktop Zeek `9.0.2` runner, parser & `0002` migration | Done (Live Docker Verified) | [`PHASE3_COMPLETION_REPORT.md`](docs/v2/PHASE3_COMPLETION_REPORT.md) |
| **Phase 4** | Conservative correlation engine, SQL timeline, hardening (`0003`/`0004`) | Done (Hardened & Audited) | [`PHASE4_COMPLETION_REPORT.md`](docs/v2/PHASE4_COMPLETION_REPORT.md) |
| **Phase 5** | Two-track Exposure Replay Lab (Track A loopback + Track B Docker) | Done (Scope Verified) | [`PHASE5_COMPLETION_REPORT.md`](docs/v2/PHASE5_COMPLETION_REPORT.md) |
| **Phase 6** | Opt-in consent-gated Gemini Copilot & `0005` migration | Done (Automated + Live Gemini Tested) | [`PHASE6_COMPLETION_REPORT.md`](docs/v2/PHASE6_COMPLETION_REPORT.md) |
| **Phase 7** | React 19 glassmorphism UI, Chrome MV3 integration, Vercel web showcase & cleanup | Done (Build/Unit/Chrome QA Verified; Manual `chrome://extensions` Load Pending) | [`PHASE7_COMPLETION_REPORT.md`](docs/v2/PHASE7_COMPLETION_REPORT.md) |
| **Phase 8** | Production `v2.0.0` packaging, benchmarks & interactive desktop Chrome E2E | Planned / Next | Pending |

---

## 26. Documentation Index

- **[Central Documentation Hub](docs/README.md)** — Getting Started, ADRs (`001`–`008`), Architecture & v0.1 Historical Baselines
- **[TokenTrace v2 Index](docs/v2/README.md)** — Complete catalog of v2 architecture specs, contracts, audits & phase reports
- **[Setup Guide](docs/SETUP.md)** — End-to-end Chrome, React, Python, Alembic, Docker Zeek & Gemini setup
- **[Development Guide](docs/DEVELOPMENT.md)** — Code organization, `TT_*` messaging & schema workflows
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** — Fixes for companion reachability, migrations, Chrome `Load unpacked` & Zeek scope
- **[Threat Model v2](docs/v2/THREAT_MODEL_V2.md)** & **[Data Retention Policy](docs/v2/DATA_RETENTION.md)**
- **[React Extension Integration Report](docs/v2/REACT_EXTENSION_INTEGRATION_REPORT.md)** & **[Repository Cleanup Report](docs/v2/REPOSITORY_CLEANUP_REPORT.md)**

---

## 27. Contributing

Contributions are welcome via [GitHub Issues](https://github.com/AryanMohite0/TokenTrace/issues) and focused pull requests on `v2-dev`. Please review [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a PR:
- Keep raw secrets, HMAC fingerprints, API keys, and `.env` files strictly out of persistent storage, frontend bundles, logs, and Git commits.
- Keep Personal Mode 100% functional without backend dependencies.
- Run `npm test`, `node --check`, `compileall`, and `pytest -v` cleanly before submitting changes.

*(Note: No repository `LICENSE` file has been selected or added by the project maintainer yet.)*

---

## 28. Closing Note

<div align="center">

**TokenTrace 2.0** — *Transparent security boundaries, ephemeral browser matching, and verifiable local telemetry.*

</div>
