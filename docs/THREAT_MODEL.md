# TokenTrace MVP threat model

## Goal
Detect an observable instance where a browser-accessible credential candidate belonging to a monitored origin appears as a complete value (or one of a small set of reversible representations) in an outbound request to an unapproved origin.

## In scope
- JavaScript-readable cookies (`document.cookie` only; HttpOnly cookies are not readable here).
- `localStorage` and `sessionStorage` values in the top-level monitored page.
- Outbound HTTP(S) request URLs, query parameters, supported form data, and bounded raw request bodies (`<= 100 KiB` strict UTF-8, JSON depth `<= 6`) exposed by Chrome `webRequest.onBeforeRequest` for the monitored top-level frame (`frameId === 0`) with matching initiator attribution.
- Exact HMAC fingerprint matching after bounded URL/Base64 normalization.
- Origin-based allow/deny evaluation with a per-source-origin approved destination list.

## Out of scope for the MVP
- HttpOnly cookie extraction or detection of server-attached Cookie headers.
- Reliable observation of Authorization headers.
- WebSocket message frames, WebRTC data channels, encrypted/custom payloads, arbitrary token fragmentation, or process-level malware.
- Detecting malicious extensions that have their own cookie/storage permissions.
- Confirming that an attacker received, extracted, or replayed an exposed credential.
- Automatically blocking requests. Normal Manifest V3 extensions generally cannot use `webRequestBlocking`.

## Security and privacy properties
- Source credential values are read and fingerprinted in the isolated extension content-script world; outbound request candidates are examined inside the extension service worker. Neither raw credential values nor request bodies are included in runtime messages.
- Content scripts send only HMAC-SHA-256 fingerprints and non-secret source metadata to the service worker.
- The HMAC key (`tt_hmac_key_b64`), active tab-to-origin map (`tt_monitored_tabs`), and fingerprint index (`tt_fingerprint_vault`) live in `chrome.storage.session`; they are not written to persistent extension storage. The current credential snapshot is replaced on rescans so credentials cleared during logout/rotation are no longer matchable, and revoking optional host permissions stops monitoring and clears session snapshots.
- Alert records contain source/destination origins, source type/label, method, timestamp and request ID; they contain no credential value, raw request body, query string, or fingerprint.
- The demo receiver logs request metadata only (method, route pathname, byte count) and never logs a query string or body.
- Persistent alert history (`tt_alerts`) is capped at 100 records; trusted destinations (`tt_trusted_origins`) are capped at 100 origins per source origin.

## Important limitations
- Browser APIs do not expose all network payloads. An absent alert is not proof that no credential was exposed.
- Candidate recognition uses heuristics. A high-entropy value may be a non-authentication identifier; the product calls these candidates, not confirmed credentials.
- HMAC does not guarantee physical zeroization of JavaScript strings from memory. The guarantee is that values are not transmitted, logged or persistently stored by TokenTrace.
- A third-party destination is not inherently malicious. Unknown destinations are treated as unapproved until the user explicitly trusts them for a particular source origin.
- Trusting a destination suppresses future alerts for that source/destination pair; users should only do so when they understand the relationship.

## Safe test procedure
Use only the included local victim page and fake token. Never place real credentials in the demo, test fixtures, logs, screenshots or issue reports.
