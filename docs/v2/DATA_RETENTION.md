# TokenTrace 2.0 — Data Classification & Retention Policy

| Data Category | Classification | Storage Location | Retention | Cleanup |
|---|---|---|---|---|
| **Browser HMAC key & vault** | Ephemeral Secret / Hashes | `chrome.storage.session` | Browser / tab session | Cleared on restart, reload, Stop, tab close, cross-origin nav, permission revoke |
| **Sanitized alerts & trusted origins** | Sanitized Metadata / Policy | `chrome.storage.local` | `100` alerts / until revoked | Clear button / per-pair trust revocation |
| **Extension & network producer tokens** | API Auth Secrets | `chrome.storage.session` / Windows user-ACL keystore | Session / rotatable | Cleared on unpair / rotation |
| **IndexedDB browser outbox** | Sanitized Queue | Extension `IndexedDB` | Until acked (`<= 500` events / `7d`) | Deleted on ack or expiry |
| **Docker Zeek raw logs (bind mount)** | Temporary Untrusted Logs | `%LOCALAPPDATA%\TokenTrace\zeek-logs\` | Rotated hourly / `50 MiB` cap | Pruned after parser ingestion & rotation |
| **SQLite browser & network observations** | Sanitized Metadata | `%LOCALAPPDATA%\TokenTrace\data\` | Browser `30d`, Network `7d` | Retention sweep |
| **SQLite correlations, incidents & Gemini records** | Investigation Records | `%LOCALAPPDATA%\TokenTrace\data\` | Retained with investigation | Deleted on incident deletion |
| **Raw credentials, bodies, full query strings, HMAC hashes, packet payloads** | **FORBIDDEN** | **Never persisted** | `0 ms` | Blocked by allowlists & zero-leak checks |
