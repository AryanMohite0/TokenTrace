# TokenTrace 2.0 Setup Guide

This guide covers full local setup for the Chrome MV3 extension (`dist/extension`), Vite UI preview (`npm run dev`), Python FastAPI companion, SQLite migrations, Docker Zeek `9.0.2` node, and optional Gemini Copilot.

---

## 1. Prerequisites

- **OS:** Windows 10/11 (primary tested target for companion & Docker Desktop integration)
- **Browser:** Google Chrome `116+` (`chrome.sidePanel` API support)
- **Node.js:** `20+` (v26 tested) + `npm`
- **Python:** `3.12+` (`3.13` tested) with `venv`
- **Docker Desktop:** Optional — required only for the Zeek network sensor and Exposure Replay Lab Track B

---

## 2. Frontend & Extension Build

From the repository root:

```powershell
npm install
npm run build
```

`npm run build` outputs a clean Manifest V3 unpacked package to `dist/extension/` containing:
- `manifest.json` (`side_panel.default_path: "ui/panel.html"`)
- `ui/panel.html` + bundled local `./assets/*.js` and `./assets/*.css`
- `background/service-worker.js`, `content/scanner.js`, `lib/*.js`, `ui/panel-helpers.js`

For standalone UI layout inspection outside Chrome (displays a **`Vite Development Preview`** notice; Chrome extension runtime APIs remain inactive):

```powershell
npm run dev
```

Open `http://localhost:5173/`.

---

## 3. Load Unpacked Extension in Chrome

1. Navigate to `chrome://extensions`.
2. Toggle **Developer mode** ON.
3. Click **Load unpacked** and choose `<repo-root>\dist\extension`.
4. Note the 32-character Extension ID shown on the extension card (for default path `C:\Users\ACER ASPIRE 5\.gemini\antigravity\scratch\TokenTrace\dist\extension` on Windows, Chrome computes deterministic ID `gabcndbhfmilmbcagljijajepehlbjlj`; copy whatever ID your machine shows).
5. Open any `http://` or `https://` website (such as `npm run demo` on `http://127.0.0.1:4173`) and click the TokenTrace toolbar icon.

*(Note: Branded desktop Chrome `158` blocks `--load-extension` from automated CLI launches; use `chrome://extensions` **Load unpacked** interactively.)*

---

## 4. Python Companion & SQLite Setup

From the repository root:

```powershell
python -m venv companion\.venv
companion\.venv\Scripts\python.exe -m pip install -e "companion[dev]"
```

Always check and upgrade the local SQLite database (`%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` by default) from inside `companion\`:

```powershell
cd companion
.\.venv\Scripts\python.exe -m tokentrace.cli.main db status
.\.venv\Scripts\python.exe -m tokentrace.cli.main db upgrade
```

Expected current head: `0005_phase6_ai_analyses`. Back up any existing database before upgrading custom installations; never reset an existing user DB.

Start the loopback companion (`127.0.0.1:8765`):

```powershell
.\.venv\Scripts\python.exe -m tokentrace.cli.main companion start --extension-id <YOUR_32_CHAR_EXTENSION_ID>
```

Check companion health & readiness without starting the daemon:

```powershell
.\.venv\Scripts\python.exe -m tokentrace.cli.main companion status --extension-id <YOUR_32_CHAR_EXTENSION_ID>
.\.venv\Scripts\python.exe -m tokentrace.cli.main companion diagnostics --extension-id <YOUR_32_CHAR_EXTENSION_ID>
```

---

## 5. Docker Desktop & Zeek Setup (Optional)

Ensure Docker Desktop is running, then verify pinned Zeek image readiness:

```powershell
cd companion
.\.venv\Scripts\python.exe -m tokentrace.cli.main sensor check
```

Reference Compose service: [`network-sensor/docker-compose.yml`](../network-sensor/docker-compose.yml).  
Detailed Windows + Docker setup notes: [Windows Setup](v2/WINDOWS_UBUNTU_SETUP.md) and [Docker Network Architecture](v2/DOCKER_NETWORK_ARCHITECTURE.md).

---

## 6. Optional Gemini Copilot Setup

Gemini interpretation is **disabled by default** and never required for Personal Mode, Zeek monitoring, or Replay Lab.

To enable locally:
1. Review [`.env.example`](../.env.example).
2. Set `TOKENTRACE_GEMINI_ENABLED=true` and `GEMINI_API_KEY=<your-key>` (or `GOOGLE_API_KEY`) in the shell running the companion (or pass `--gemini-enabled` to `companion start`).
3. Keep raw secrets out of `.env.example` and never commit a `.env` file.
4. In Developer Mode -> **AI Copilot**, select an incident, click **Preview sanitized evidence** locally, verify `allowed_evidence_ids` and digest, then explicitly click **Approve & ask Gemini**.

