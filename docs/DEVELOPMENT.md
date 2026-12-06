# TokenTrace Development Guide

## Architecture Summary

TokenTrace separates unprivileged browser detection from optional privileged companion analysis:

1. **Extension Core & Background (`content/scanner.js`, `lib/*.js`, `background/service-worker.js`):**
   - Pure JS ES modules running directly in MV3 (`lib/core.js`, `lib/events.js`, `lib/outbox.js`, `lib/uploader.js`).
   - `service-worker.js` manages per-tab monitoring vaults (`chrome.storage.session`), alert history and destination allowlists (`chrome.storage.local`), IndexedDB outbox batching, companion pairing, and `TT_*` message routing.
2. **React Side Panel (`src/panel/`):**
   - `extensionBridge.js` is the single frontend boundary communicating with `background/service-worker.js` via `chrome.runtime.sendMessage` and a deduplicated `WeakMap`-backed `subscribeExtensionEvents` listener.
   - `PersonalDashboard` + `PrivacyCenter` remain fully decoupled from Developer Mode.
   - Lazy-loaded `DeveloperDashboard` integrates `CompanionPanel`, `SensorPanel`, `InvestigationTimeline`, `ReplayLab`, `AICopilot`, and `DeveloperDiagnostics`.
   - `ui/panel.html`, `ui/panel.js`, and `ui/panel.css` are the legacy v0.1 vanilla UI retained because Phase 1–6 regression suites still verify them (`npm test`); `ui/panel-helpers.js` is shared with `src/panel/services/dataAdapter.js`.
3. **Python Companion (`companion/src/tokentrace/`):**
   - Clean layered architecture: `api/` (FastAPI routes, `Host`/`Origin` middleware, bearer auth) -> `application/` (correlation, pairing, ingestion, Replay Lab, retention, Gemini Copilot) -> `domain/` -> `infrastructure/` (`persistence/`, `zeek/`, `gemini/`).
   - Strict `127.0.0.1` loopback binding, Alembic migrations (`0001` through `0005`), and shared schema alignment against `shared/contracts/*.json`.

---

## Development Commands

| Task | Command | Notes |
|---|---|---|
| Build production extension | `npm run build` | Outputs `dist/extension/` |
| UI layout preview server | `npm run dev` | Serves `src/panel/panel.html` at `http://localhost:5173/` (`DEV PREVIEW`) |
| Run full JS/React/E2E suite | `npm test` | Runs `vite build`, `node --test tests/*.test.mjs`, and `vitest run` |
| Run React UI tests only | `npm run test:react` | JSDOM + Testing Library (`tests/react/panel.ui.test.jsx`) |
| Run Python backend tests | `companion\.venv\Scripts\python.exe -m pytest -v companion\tests` | Includes live Docker Desktop + Zeek + mocked Gemini tests |
| Compile-check Python sources | `companion\.venv\Scripts\python.exe -m compileall -q companion\src` | Verifies syntax across companion modules |
| Check JS syntax | `node --check background/service-worker.js` | Repeat for `content/scanner.js`, `lib/*.js`, `ui/panel-helpers.js` |
| Run demo victim/receiver | `npm run demo` | Starts `127.0.0.1:4173` (victim) and `127.0.0.1:4174` (receiver) |
| Prune companion retention data | `python -m tokentrace.cli.main data prune` | Run from `companion/` with `.venv` Python |

---

## Modifying `TT_*` Messages or Event Schemas

1. Update or validate JSON Schema contracts in [`shared/contracts/`](../shared/contracts/) (`browser-exposure.v1.schema.json`, `exposure-correlation.v1.schema.json`, `network-*.v1.schema.json`, `ai-analysis.v1.schema.json`).
2. Update [`background/service-worker.js`](../background/service-worker.js) handler + [`tests/companion.test.mjs`](../tests/companion.test.mjs) / [`tests/connectivity.e2e.test.mjs`](../tests/connectivity.e2e.test.mjs).
3. Expose typed bridge wrappers in [`src/panel/services/extensionBridge.js`](../src/panel/services/extensionBridge.js) and cover with [`tests/react/panel.ui.test.jsx`](../tests/react/panel.ui.test.jsx).
4. Keep pairing secrets, API keys, raw credentials, cookies, bodies, and HMAC fingerprints completely out of `src/panel/`, `chrome.storage.local`, and logs.

