# TokenTrace 2.0 — Data Classification & Retention Policy

| Data Category | Classification | Storage Location | Retention | Cleanup |
|---|---|---|---|---|
| **Browser HMAC key & vault** | Ephemeral Secret / Hashes | `chrome.storage.session` | Browser / tab session | Cleared on restart, reload, Stop, tab close, cross-origin nav, permission revoke |
| **Sanitized alerts & trusted origins** | Sanitized Metadata / Policy | `chrome.storage.local` (`tt_alerts`, `tt_trusted_origins`) | `100` alerts / until revoked | Clear button / per-pair trust revocation |
| **Developer Mode opt-in preference** | User Preference (`enabled`, `optedInAt`) | `chrome.storage.local` (`tt_developer_mode`) | Until toggled off | Explicit opt-out in side panel (never stores bearer tokens) |
| **Extension & network producer tokens** | API Auth Secrets | `chrome.storage.session` (`tt_companion_session`) / SQLite `pairing_sessions` (`token_digest` SHA-256 only) | `8h` session / browser session | Cleared on disconnect/revoke, `401`, browser restart, or expiry |
| **IndexedDB browser outbox** | Sanitized Queue (`tokentrace_outbox_v2`: `events`, `metadata`) | Extension `IndexedDB` (Developer Mode only) | Until acked (`<= 500` events, `<= 16 KiB`/event, `7d` TTL) | Deleted on durable server ack, expiry (`expired_count` tracked), or confirmed opt-out (`clearAll`); overflow increments `overflow_count` without silent drop |
| **Docker Zeek raw logs (bind mount)** | Temporary Untrusted Logs | `%LOCALAPPDATA%\TokenTrace\zeek\runs\<run_id>\logs\` | `<= 512 MiB` / hourly rotation | Pruned after durable SQLite commit + checkpoint (`prune_processed_raw_logs`); retained on parse/DB error for safe retry |
| **SQLite browser & network observations** | Sanitized Metadata | `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` | Browser `30d`, Network `7d`, Zeek runs `30d` | `python -m tokentrace data prune` / `RetentionService` |
| **SQLite correlations & investigation timeline** | Sanitized Correlation Metadata (`exposure_correlations`) | `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` | Cascade-deleted with `browser_observations` (`30d` prune) | `CASCADE` on `browser_event_id`, `SET NULL` on `zeek_run_id` |
| **SQLite opt-in Gemini analyses (`ai_analyses`)** | Sanitized AI Explanation Records (`ai.analysis.completed`, excluding API keys & raw secrets) | `%LOCALAPPDATA%\TokenTrace\data\tokentrace.db` | Same as parent browser observation (`30d` prune) | `ON DELETE CASCADE` on `browser_event_id`, `ON DELETE SET NULL` on `correlation_id`, plus `AiAnalysisRepository.prune_expired` via `RetentionService` |
| **Raw credentials, bodies, full query strings, HMAC hashes, packet payloads** | **FORBIDDEN** | **Never persisted** | `0 ms` | Blocked by allowlists & zero-leak checks |
