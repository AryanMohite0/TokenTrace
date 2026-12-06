# Contributing to TokenTrace

Thank you for helping improve TokenTrace. Please follow these guidelines to preserve security invariants, isolation guarantees, and clean Git hygiene.

## Development Workflow

1. Work from the active integration branch (`v2-dev` for TokenTrace 2.0 changes) and keep pull requests focused.
2. Never commit secrets, `.env` files, `node_modules/`, `.venv/`, `dist/`, local SQLite `.db` files, or generated `.log` / `.pcap` captures.
3. Update relevant documentation under [`docs/`](docs/README.md) when adding commands, environment variables, or message contracts.

## Non-Negotiable Architecture & Security Rules

- **No Raw Secret Persistence:** Never persist raw tokens, cookies, request bodies, pairing codes, API keys, or 64-hex HMAC fingerprints into `chrome.storage.local`, IndexedDB, SQLite, DOM `localStorage`, or logs.
- **Personal Mode Isolation:** Keep Personal Mode completely functional without the companion backend, Zeek, or Gemini enabled. Never auto-dispatch companion network probes inside `TT_GET_STATE` or Personal Mode flows.
- **Extension Messaging Bridge Only:** React components in [`src/panel/`](src/panel/) must communicate exclusively through [`src/panel/services/extensionBridge.js`](src/panel/services/extensionBridge.js) -> `chrome.runtime.sendMessage` -> [`background/service-worker.js`](background/service-worker.js).
- **Loopback & Auth Boundary:** Preserve strict `127.0.0.1` binding, `Host` + Chrome `Origin` validation, `X-TokenTrace-Client`, bearer token storage strictly in `chrome.storage.session`, and MV3 CSP (`script-src 'self'; object-src 'self';`).
- **Evidence Honesty:** Never fabricate correlation matches across `outside_capture_scope` or allow Gemini Copilot explanations to override deterministic verdicts.

## Required Pre-PR Checks

```powershell
# Production build + Node/E2E tests + Vitest React tests
npm test

# JS syntax verification
node --check background/service-worker.js
node --check content/scanner.js
node --check lib/core.js
node --check ui/panel-helpers.js

# Python compilation & backend tests
companion\.venv\Scripts\python.exe -m compileall -q companion\src
companion\.venv\Scripts\python.exe -m pytest -v companion\tests
```

See [Development Guide](docs/DEVELOPMENT.md) and [Setup Guide](docs/SETUP.md) for environment setup details.

