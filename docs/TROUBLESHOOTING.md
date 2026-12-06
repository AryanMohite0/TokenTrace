# TokenTrace Troubleshooting Guide

## 1. Opening `http://localhost:5173/` shows HTTP 404 or "Chrome extension runtime required"

- **HTTP 404 on `/`:** Start Vite using `npm run dev` from the repository root (`vite.config.js` includes dev-server middleware rewriting `/` to `/panel.html`). Ensure no older `vite` process from before the config update is still bound to port `5173`.
- **"Chrome extension runtime required" in production build:** This message is intentional security behavior when opening `dist/extension/ui/panel.html` directly as a webpage outside Chrome's extension environment. Load `dist\extension` via `chrome://extensions` -> **Load unpacked** instead.

## 2. Chrome CLI `--load-extension` Fails or Extension Won't Load Automated

- Branded desktop **Google Chrome 158** and **Microsoft Edge 158** block `--load-extension` flags passed via CLI automation.
- Load `C:\Users\ACER ASPIRE 5\.gemini\antigravity\scratch\TokenTrace\dist\extension` manually once via `chrome://extensions` (Developer mode ON -> **Load unpacked**).
- If `manifest` or service worker changes, run `npm run build` and click the **Reload** icon on TokenTrace inside `chrome://extensions`.

## 3. Companion Shows "Unavailable" vs "Disconnected" (or Pairing Fails with 403 / 401)

- **Companion unreachable (`status: "unavailable"`):** A paired session exists in `chrome.storage.session`, or Developer Mode polled health during `TT_GET_DEVELOPER_STATE`, and `http://127.0.0.1:8765/api/v1/health` failed. Start the companion:
  ```powershell
  cd companion
  .\.venv\Scripts\python.exe -m tokentrace.cli.main companion start --extension-id <YOUR_EXTENSION_ID>
  ```
- **HTTP `403` (`Origin` rejection):** Confirm the `--extension-id` argument passed to `companion start` matches the exact 32-character ID on `chrome://extensions` (for the default workspace `dist\extension` path on Windows: `gabcndbhfmilmbcagljijajepehlbjlj`).
- **HTTP `401` (Expired / Invalid Session):** Re-run pairing in Developer Mode using the latest `XXXX-XXXX` one-time pairing code printed on companion startup. Note that restarting the companion preserves valid sessions backed by SQLite; clearing browser session storage requires re-pairing.
- **Missing loopback permission:** Approve `http://127.0.0.1/*` when prompted by Chrome during pairing.

## 4. Database Migration Errors or Missing `ai_analyses` Table

- Check current Alembic revision from `companion\`:
  ```powershell
  .\.venv\Scripts\python.exe -m tokentrace.cli.main db status
  ```
- If `current_heads` is behind `0005_phase6_ai_analyses` (e.g. `0001_initial_phase2`), stop the companion, back up `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` externally, and run:
  ```powershell
  .\.venv\Scripts\python.exe -m tokentrace.cli.main db upgrade
  ```
- Never delete an existing database to bypass schema upgrades.

## 5. Why Browser Traffic Shows `outside_capture_scope` in Zeek

- On Windows + Docker Desktop, the Zeek `9.0.2` container listens on its Linux VM `eth0` interface (`capture_scope: "docker_visible_traffic"`).
- Normal Chrome requests sent from the Windows host to `127.0.0.1` or external sites do not cross Docker `eth0`, so deterministic correlation accurately classifies them as `outside_capture_scope` instead of guessing false matches. Use **Replay Lab -> Run Track B** to generate real container-originated test traffic through Docker `eth0`.

## 6. Gemini Copilot Shows "Unconfigured (no API key)" or "Disabled"

- Sanitized previews and saved SQLite analysis history remain usable offline.
- To enable external calls, set `TOKENTRACE_GEMINI_ENABLED=true` and `GEMINI_API_KEY=<key>` in the companion's process environment before starting it. See [`docs/SETUP.md`](SETUP.md#6-optional-gemini-copilot-setup).

