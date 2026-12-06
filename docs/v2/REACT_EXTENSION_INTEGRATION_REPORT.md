# TokenTrace 2.0 — React & Chrome Extension Integration Report

**Branch:** `v2-dev`  
**Deployment Target:** Manifest V3 Chrome Extension ([dist/extension](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/dist/extension))  
**Backend Stack Preserved:** MV3 [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js) -> Local Python FastAPI Companion (`127.0.0.1:8765`) -> SQLite (`0005_phase6_ai_analyses`)

---

## 1. End-to-End Integration Architecture

The React frontend in `src/panel/` runs directly as the packaged Chrome Manifest V3 side panel (`manifest.json` -> `side_panel.default_path: "ui/panel.html"`), communicating strictly through the Chrome runtime bridge rather than direct frontend HTTP requests:

```text
React Side Panel (src/panel/* -> dist/extension/ui/panel.html)
  -> extensionBridge.js (chrome.runtime.sendMessage + singleton event listener)
  -> MV3 Service Worker (background/service-worker.js, TT_* handlers)
  -> FastAPI Companion (http://127.0.0.1:8765, Host/Origin + Bearer + X-TokenTrace-Client)
  -> SQLite (0005_phase6_ai_analyses) + Docker Desktop / Zeek 9.0.2 + Optional Gemini
```

### Runtime Context Separation (Dev vs Production)

| Mode / Context | `chrome.runtime.sendMessage` | Behavior |
|---|---|---|
| **Chrome Extension Side Panel** (`dist/extension` loaded via `chrome://extensions`) | Available | Live Chrome tabs, permissions, MV3 `service-worker.js`, IndexedDB outbox, Companion, Zeek, Replay Lab, and Gemini Copilot |
| **Vite Development Preview** (`npm run dev` on `http://localhost:5173/`) | Unavailable | Serves [panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/panel.html) via dev middleware rewrite (`/` -> `/panel.html`) and renders explicit **`Vite Development Preview`** banner without faking backend connectivity |
| **Production Bundle Opened Directly Outside Extension** (`dist/extension/ui/panel.html` without Chrome extension runtime) | Unavailable | Fails closed with explicit **`Chrome extension runtime required`** error card (`isProductionMissingRuntime`), never simulating a connected dashboard |

*(Note: During integration testing, we also fixed `vite.config.js` dev server middleware for `/` -> `/panel.html` and replaced optional-chained `import.meta?.env?.DEV` with static `import.meta.env.DEV` in [extensionBridge.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/services/extensionBridge.js) so Vite statically injects `DEV=true` in development and `DEV=false` in production builds.)*

---

## 2. Functionality-to-Component & Contract Mapping

| Existing Functionality | Extension / Backend Layer | React Component / Hook | Runtime Messages (`TT_*`) |
|---|---|---|---|
| **Active tab state & monitoring** | `service-worker.js`, `content/scanner.js` | `PersonalDashboard`, `useDashboardData` | `TT_GET_STATE`, `TT_START_MONITORING`, `TT_STOP_MONITORING`, `TT_RESCAN` |
| **Exposure alerts & clearing** | `service-worker.js`, `chrome.storage.local` | `ExposureCard`, `PersonalDashboard` | `TT_GET_STATE`, `TT_CLEAR_ALERTS` |
| **Destination trust management** | `service-worker.js`, `chrome.storage.local` | `ExposureCard`, `PrivacyCenter` | `TT_TRUST_DESTINATION`, `TT_REVOKE_TRUST_DESTINATION` |
| **Developer Mode opt-in & outbox** | `lib/outbox.js` (IndexedDB), `service-worker.js` | `DeveloperDashboard`, `DeveloperDiagnostics` | `TT_GET_DEVELOPER_STATE`, `TT_SET_DEVELOPER_MODE`, `TT_CLEAR_OUTBOX`, `TT_FLUSH_OUTBOX` |
| **Companion pairing & live status** | `service-worker.js`, `chrome.storage.session`, FastAPI `/api/v1/health` & `/pairing/complete` | `CompanionPanel`, `useCompanion` | `TT_PAIR_COMPANION`, `TT_DISCONNECT_COMPANION`, `TT_GET_DEVELOPER_STATE` |
| **Docker Zeek `9.0.2` sensor** | `service-worker.js` -> Companion `/api/v1/network/*` | `SensorPanel`, `useCompanion` | `TT_GET_NETWORK_SENSOR_STATUS`, `TT_START_NETWORK_SENSOR`, `TT_STOP_NETWORK_SENSOR` |
| **Investigation timeline & correlation** | `service-worker.js` -> Companion `/api/v1/timeline`, `/api/v1/correlations/run` | `InvestigationTimeline`, `InvestigationDetails`, `useTimeline` | `TT_GET_TIMELINE`, `TT_RUN_CORRELATION` |
| **Exposure Replay Lab (Track A / Track B)** | `service-worker.js` -> Companion `/api/v1/lab/*` | `ReplayLab`, `useLab` | `TT_GET_LAB_STATUS`, `TT_START_LAB_SESSION`, `TT_RUN_DOCKER_REPLAY`, `TT_CLEANUP_LAB` |
| **Opt-in Gemini Copilot & saved analyses** | `service-worker.js` -> Companion `/api/v1/ai/{status,preview,analyze,analyses}` | `AICopilot`, `useAICopilot` | `TT_GET_AI_STATUS`, `TT_GET_AI_ANALYSES`, `TT_PREVIEW_AI_ANALYSIS`, `TT_RUN_AI_ANALYSIS` |
| **SW suspension / wake-up rehydration** | MV3 worker restart + `visibilitychange` / `storage.onChanged` | `useDashboardData`, `extensionBridge.js` | `subscribeExtensionEvents`, `visibilitychange` auto-refresh |
| **Side-panel opening behavior** | `chrome.action.onClicked` + `chrome.sidePanel.setPanelBehavior` | Extension toolbar icon click | Opens `ui/panel.html` |

---

## 3. Security, Hygiene & Lifecycle Safeguards Verified

- **MV3 Content Security Policy:** Built [dist/extension/ui/panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/dist/extension/ui/panel.html) loads only local `./assets/panel-*.js` and `./assets/style-*.css`, with zero inline scripts, zero `eval`, zero remote HTTP(S) scripts/fonts, and zero `@vite/client` or `localhost:5173` references.
- **Zero Frontend Secrets:** Pairing codes are cleared immediately after submit; bearer tokens remain strictly in `chrome.storage.session` inside [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js); React components never write credentials or tokens to `localStorage` or DOM storage.
- **Zero Duplicate Chrome Listeners:** `subscribeExtensionEvents` in [extensionBridge.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/services/extensionBridge.js) uses a `WeakMap` keyed by `chrome` runtime instance so multiple mounted React hooks share a single native listener per Chrome event and detach all listeners when subscriber count reaches zero.
- **Honest Degraded States:** Companion offline probes return `"unavailable"` (distinct from unpaired `"disconnected"`), Gemini operates safely when unconfigured (`ready: false`) with local sanitized preview and saved SQLite analysis listing still functioning, and Zeek `docker_visible_traffic` scope honesty (`outside_capture_scope`) remains preserved.

---

## 4. Verification Summary

| Check | Status | Details |
|---|---|---|
| Production Extension Build (`npm run build`) | **PASS** | Compiles `dist/extension/` (`manifest.json`, `ui/panel.html`, hashed JS/CSS chunks, `background/`, `content/`, `lib/`, `ui/panel-helpers.js`) |
| Node / E2E Test Suite (`node --test tests/*.test.mjs`) | **PASS** (`96 passed, 0 failed`) | Includes real FastAPI + Alembic `0005` SQLite + MV3 SW lifecycle (`TT_GET_AI_ANALYSES`, pairing, SW restart recovery, offline `"unavailable"` -> reconnect recovery) and built `dist/extension` audit |
| React & Bridge Unit/Integration Suite (`vitest run`) | **PASS** (`5 passed, 0 failed`) | Covers Personal/Developer isolation, Dev Preview vs Production missing-runtime fail-closed state, singleton Chrome listener deduplication & teardown, named bridge wrappers, and saved AI analyses retrieval |
| Python Backend & Docker/Zeek Tests (`pytest -v`) | **PASS** (`42 passed`) | Covers database migrations (`0001`–`0005`), Host/Origin/Bearer auth, Zeek capture & correlation, Replay Lab Track B, and Gemini safety defenses |
| Chrome `158` Bundle Verification (`verify_extension_bundle.mjs`) | **PASS** | Verified under strict `script-src 'self'; object-src 'self';` CSP in Chromium/Chrome 158: fail-closed outside extension context (`failsClosed: true`), clean Personal/Developer render under mocked extension runtime (`errors: []`, zero horizontal overflow) |
| Vite Dev Preview Check (`verify_vite_dev.mjs`) | **PASS** | `http://localhost:5173/` serves HTTP `200`, mounts React root, and shows the `Vite Development Preview` notice with zero console errors |
| Live Interactive Unpacked Extension in Branded Chrome `158` | **MANUAL STEP REQUIRED** | Desktop Google Chrome `158` and Microsoft Edge `158` block `--load-extension` from automated CLI flags. Load `C:\Users\ACER ASPIRE 5\.gemini\antigravity\scratch\TokenTrace\dist\extension` via `chrome://extensions` -> **Load unpacked** (deterministic unpacked ID: `gabcndbhfmilmbcagljijajepehlbjlj`) |

