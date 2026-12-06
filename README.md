# TokenTrace

**Local-first browser credential exposure monitor.** TokenTrace inspects browser-accessible credential candidates in an explicitly monitored tab's storage, fingerprints them locally with an ephemeral HMAC-SHA-256 key, and checks supported outbound HTTP(S) request data for exact matches sent to unapproved destinations.

> **MVP status & scope:** Detection and plain-language explanation only—never request blocking or proof of successful session hijacking. Automated Node validation passes, while interactive Chrome runtime verification remains pending manual execution.

## What TokenTrace does

```text
Monitored top-level tab
   ├─ Isolated content scanner: localStorage / sessionStorage / JS-readable cookies
   │      └─ Ephemeral HMAC-SHA-256 fingerprints + safe metadata → service worker
   └─ Observe-only webRequest (onBeforeRequest, frameId === 0)
          └─ URL query/path + formData + bounded raw body (<= 100 KiB UTF-8)
                 ↓
          Exact HMAC fingerprint lookup (chrome.storage.session)
                 ↓
          Exact-origin trust evaluation (chrome.storage.local allowlist)
                 ↓
          Sanitized metadata alert → Chrome side panel
```

There is no backend, cloud database, telemetry, or AI dependency.

## What TokenTrace detects

- **Credential candidate sources (top-level page only):**
  - `localStorage`, `sessionStorage`, and JavaScript-readable `document.cookie` entries classified as `auth_named`, `jwt_shaped`, or `high_entropy_candidate` (`12..8192` chars).
- **Supported outbound request locations (top-level `frameId === 0` with valid attribution):**
  - URL query parameter values and token-like URL path segments.
  - `requestBody.formData` fields.
  - Bounded raw request bodies (`<= 100 KiB` strict UTF-8, zero control/NUL bytes): JSON objects/arrays (up to depth `6`), `application/x-www-form-urlencoded` forms, and single-token plain-text bodies.
- **Canonical representations:** Exact full values and up to 8 bounded reversible variants (URL-encoded/decoded, Base64/Base64URL). No 16-byte sliding windows or partial substring matching.

## What TokenTrace cannot detect

- `HttpOnly` cookie values and browser-attached `Cookie` headers.
- `Authorization` headers (ordinary `webRequest.onBeforeRequest` does not provide comprehensive header inspection).
- WebSocket frames, WebRTC data channels, encrypted payloads, or arbitrary custom encodings/fragmentation.
- Subframe (`iframe`) requests (`frameId !== 0`), service-worker requests without a tab (`tabId: -1`), or requests missing unambiguous attribution.
- Raw bodies exceeding `100 KiB` (skipped in full without partial prefix parsing), binary uploads, or file uploads.
- Malicious browser extensions that hold their own permissions.
- Whether a destination actually stored, replayed, or abused a matched value (an alert shows **observed exposure**, not confirmed account takeover).

## Requirements

- Google Chrome 116 or newer.
- Node.js 20+ (only required for the local demo server and automated test suite; zero third-party npm dependencies).

## Load the unpacked Chrome extension

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the extension directory (`TokenTrace`, or the release-candidate folder `release/TokenTrace-0.1.0`).
4. Open a normal `http://` or `https://` website.
5. Click the TokenTrace toolbar icon to open the side panel.
6. Click **Enable monitoring** and approve Chrome's optional website-access prompt.
7. Use **Rescan credentials** after logging in or when the site writes new tokens.

## How optional permissions work

- `manifest.json` declares `webRequest` plus `optional_host_permissions` (`http://*/*` and `https://*/*`)—no mandatory broad `host_permissions`.
- Broad HTTP(S) host access is requested **only** when you explicitly click **Enable monitoring**, because Chrome's `webRequest` API requires permission for both the monitored tab and arbitrary external destinations it contacts.
- Denying permission leaves monitoring `IDLE` / `DENIED`.
- Revoking HTTP/HTTPS access in Chrome immediately unregisters the `webRequest` observer, stops active monitoring sessions, and clears session-scoped fingerprint vaults.
- Monitoring stays off by default after extension reload or browser restart, and stops automatically if you click **Stop**, close the tab, or navigate to a different origin.

## Privacy and storage behaviour

- **Ephemeral (`chrome.storage.session`):** The 256-bit HMAC key (`tt_hmac_key_b64`), per-tab fingerprint snapshots (`tt_fingerprint_vault`), and active tab/origin map (`tt_monitored_tabs`) live only in session storage. They survive ordinary MV3 service-worker suspension and reset on extension reload, permission revocation, or browser restart.
- **Persistent (`chrome.storage.local`):** Stores only sanitized alert metadata (`tt_alerts`, capped at `100` records) and per-source-origin trusted destinations (`tt_trusted_origins`, capped at `100` destinations per source origin).
- **Zero raw secret persistence:** Raw credential values, raw request bodies, full query strings, and 64-hex HMAC fingerprints are never persisted to `chrome.storage.local`, `indexedDB`, or logs.
- **Memory note:** JavaScript does not guarantee physical memory zeroization of immutable strings during transient scanning/comparison.

## Run the controlled local demo

Use only the built-in fake demonstration token (`localStorage.access_token`). Never test with real credentials.

```bash
npm run demo
```

- Victim page: `http://127.0.0.1:4173`
- Metadata-only receiver: `http://127.0.0.1:4174` (logs only HTTP method, route pathname, and byte count—never query strings or bodies).
- Alternate loopback ports can be set via `TOKENTRACE_VICTIM_PORT` and `TOKENTRACE_RECEIVER_PORT` if `4173`/`4174` are occupied.

## Run automated tests

```bash
npm test
```

## Manual Chrome verification still required

Interactive Chrome browser execution could not be performed from the automated CLI environment. Before treating this release candidate as production-verified, manually execute in Chrome:
1. **MV3 Load & Reload:** Load unpacked in `chrome://extensions`, confirm 0 manifest errors and 0 Service Worker DevTools exceptions, and reload.
2. **Permission Grant / Revoke / Restart:** Confirm fresh startup throws no `webRequest` host-permission errors, granting activates monitoring without reload, and revoking clears active monitoring.
3. **Controlled Demo E2E (`http://127.0.0.1:4173`):** Verify `Candidate sources: 1`, positive findings for P1 (query), P2 (JSON), P3 (URL-encoded), 0 findings for P4 (`100 KiB + 1 B` binary), P5 (benign), P8 (similar value), P9 (malformed JSON), trust suppression (P6), cross-tab isolation (P10), and metadata-only receiver logs.
4. **Service-Worker Sleep Survival:** Stop TokenTrace's service worker in `chrome://serviceworker-internals`, trigger P2, and verify clean wake-up and alert generation.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/PHASE_PLAN.md`](docs/PHASE_PLAN.md), and [`docs/PHASE5_VALIDATION_REPORT.md`](docs/PHASE5_VALIDATION_REPORT.md) for full details.
