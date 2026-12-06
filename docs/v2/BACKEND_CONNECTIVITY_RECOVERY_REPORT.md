# TokenTrace 2.0 — Backend Connectivity Recovery & Integration Report

## 1. Root Causes Identified

Independent layer-by-layer diagnostics (React panel -> `extensionBridge.js` -> MV3 `service-worker.js` -> `127.0.0.1:8765` FastAPI companion -> Alembic SQLite DB -> Chrome Profile Preferences) identified both environment/runtime causes and real code/protocol bugs:

1. **Vite Dev Page Opened Instead of Unpacked Extension:** Opening `http://localhost:5173/panel.html` runs Vite as a normal webpage outside Chrome's extension runtime (`chrome.runtime.sendMessage` undefined), leaving React in `unavailable` standby with zero service-worker or companion transport. Meanwhile, Chrome's active profile (`Profile 1`) only contained a legacy v0.1 copy (`lbgbbkfjppmkhgneonbofhkhilghcflm`) at `Desktop\TokenTrace` rather than [dist/extension](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/dist/extension).
2. **Local FastAPI Companion Not Running (`127.0.0.1:8765`):** `companion status` and port inspection confirmed `port_listening: false`, causing companion pairing and API requests to fail with connection refused (`ERR_CONNECTION_REFUSED`).
3. **Outdated Local SQLite Migration Head:** `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` was still at `0001_initial_phase2` instead of `0005_phase6_ai_analyses`, which prevents `tokentrace companion start` from booting.
4. **Python Stdout Buffering Under Non-TTY Process Launch (`flush=True` missing):** Spawning `companion start` via subprocess pipes held startup banners and `One-time Pairing Code:` in Python's stdout buffer instead of flushing immediately.
5. **Service Worker Offline State Masked as `"connected"`:** `getSafeCompanionStatus()` only read `chrome.storage.session` without checking companion reachability on Developer Mode queries, leaving Developer Mode showing `Connected` (green) even after the companion exited.
6. **HTTP `403` Misclassified as Expired Bearer Session:** API handlers in [service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js) treated both `401` and `403` identically as `"Session expired"`, masking genuine `403 Origin is not authorized` (`TOKENTRACE_EXTENSION_ID` mismatch) diagnostics.

---

## 2. Database Migration State (Before & After)

- **Backup Created:** Copied existing `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` cleanly outside the repository to `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db.pre_recovery.bak` prior to inspection/repair. Zero database deletion or reset was performed.
- **Before Repair:** `{"database_exists": true, "upgraded": false, "current_heads": ["0001_initial_phase2"], "expected_heads": ["0005_phase6_ai_analyses"]}`.
- **Repair Command:** `companion\.venv\Scripts\python.exe -m tokentrace.cli.main db upgrade`.
- **After Repair:** `{"database_exists": true, "upgraded": true, "current_heads": ["0005_phase6_ai_analyses"], "expected_heads": ["0005_phase6_ai_analyses"]}`.
- **Preserved Tables Verified:** All 10 SQLite tables (`alembic_version`, `browser_observations`, `pairing_sessions`, `companion_metadata`, `zeek_runs`, `network_observations`, `zeek_log_checkpoints`, `exposure_correlations`, `exposure_correlation_candidates`, `ai_analyses`) queried cleanly with zero data loss.

---

## 3. Source Files Changed

- [background/service-worker.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/background/service-worker.js):
  - Added `getLiveCompanionStatus()` probing `GET /api/v1/health` (`1500ms` bounded `AbortController`) strictly during `TT_GET_DEVELOPER_STATE` when Developer Mode + paired session + `http://127.0.0.1/*` permission are present, transitioning unreachable backends cleanly to `status: "unavailable", connected: false` while preserving `tt_companion_session` and leaving Personal Mode 100% network-isolated.
  - Separated `HTTP 401` (clears/expires token) from `HTTP 403` (preserves session and surfaces companion `detail` such as Origin mismatch).
- [ui/panel-helpers.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/ui/panel-helpers.js): Added explicit `"unavailable"` companion status formatting (`"Companion unavailable"` / `"OFFLINE"`).
- [useDashboardData.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/hooks/useDashboardData.js), [useCompanion.js](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/hooks/useCompanion.js), [CompanionPanel.jsx](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/developer/CompanionPanel.jsx), [DeveloperDashboard.jsx](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/src/panel/developer/DeveloperDashboard.jsx): Synchronized live companion reachability updates cleanly when entering Developer Mode and added explicit **Retry companion**, **Re-pair companion**, and **Disconnect** actions on `unavailable` state.
- [main.py](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/companion/src/tokentrace/cli/main.py): Added `flush=True` to companion startup lines (URL, allowed extension origin, one-time pairing code) for reliable non-TTY launching.
- [connectivity.e2e.test.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/connectivity.e2e.test.mjs) & [panel.ui.test.jsx](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/react/panel.ui.test.jsx): Added real Uvicorn + Alembic `0005` SQLite + MV3 Service Worker E2E connectivity suite (`Tests A–E`) and React `"unavailable"` / Retry UI coverage.

---

## 4. Connectivity, Auth, SW Restart & Gemini Verification

1. **Companion Startup, Host/Origin, Pairing & Auth:**
   - Verified `tokentrace companion start` binds exclusively to `127.0.0.1:<port>`, exposes `/api/v1/health` and `/api/v1/capabilities`, rejects non-extension or mismatched `Origin` headers with `HTTP 403`, issues single-use pairing tokens, and stores bearer tokens strictly in `chrome.storage.session` (never `chrome.storage.local` or React storage).
2. **Real MV3 Service Worker ↔ Live Uvicorn Companion (`connectivity.e2e.test.mjs`):**
   - Verified opt-in → `/api/v1/pair` → authenticated correlation (`/api/v1/correlations/run`), timeline (`/api/v1/timeline`), and lab session (`/api/v1/lab/session`) → service-worker restart preserving pairing state without duplicate sessions → companion termination yielding `status: "unavailable"` while Personal Mode stays unaffected → companion restart restoring `status: "connected"` automatically.
3. **Gemini Independence & Security:**
   - Companion health, pairing, correlation, timeline, Replay Lab, and Personal Mode operate identically without `GEMINI_API_KEY` or `TOKENTRACE_GEMINI_ENABLED`; `/api/v1/ai/status` reports `ready: false` cleanly when unconfigured.
   - Zero API keys, bearer tokens, or pairing secrets appear in repository source, SQLite, or extension UI responses. *(Any key previously shared in chat must be rotated by the user outside repository files.)*

---

## 5. Verification Status (Post-Final-Edit)

| Check | Status | Notes |
|---|---|---|
| Vite MV3 production build (`npm run build`) | **PASS** | Compiled [dist/extension/ui/panel.html](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/dist/extension) with updated offline/retry/403 fixes |
| Node suites + live FastAPI E2E (`node --test tests/*.test.mjs`) | **PASS** (`96 passed, 0 failed`) | Includes new [connectivity.e2e.test.mjs](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/connectivity.e2e.test.mjs) against live `uvicorn` companion & migrated `0005` SQLite DB *(uses in-memory `chrome.*` storage/tab harness with real TCP `fetch`)* |
| React Vitest suite (`vitest run`) | **PASS** (`4 passed, 0 failed`) | Covers [panel.ui.test.jsx](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/tests/react/panel.ui.test.jsx) including `unavailable` offline state + Retry button *(mocked `chrome.*`)* |
| Python companion suite (`pytest -v`) | **PASS** (`42 passed, 1 warning`) | Full backend, Alembic `0005`, live Docker Zeek `9.0.2`, correlation, and mocked/offline Gemini tests |
| Syntax & Schemas (`compileall`, `node --check`, `Draft202012Validator`) | **PASS** | `8/8` schemas valid, `0` compilation/syntax errors |
| Live Local Companion Daemon (`127.0.0.1:8765`, `--extension-id gabcndbhfmilmbcagljijajepehlbjlj`) | **PASS** | Started using `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` (`0005_phase6_ai_analyses`); `/api/v1/health` & `/api/v1/capabilities` return `HTTP 200` |
| Interactive Desktop `chrome://extensions` Load + Side-Panel Pairing Click | **PENDING HUMAN ACTION** | Desktop Chrome `158` disables `--load-extension` CLI automation; user must click **Load unpacked → `dist\extension`** in `chrome://extensions` and complete the UI pair click against running `127.0.0.1:8765` |

