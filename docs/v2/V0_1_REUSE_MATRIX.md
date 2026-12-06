# TokenTrace v0.1 → v2.0 Module Reuse Matrix

> **Audit Basis:** Direct inspection of `C:\Users\ACER ASPIRE 5\.gemini\antigravity\scratch\TokenTrace` and baseline `npm test` run (`77/77` passing) on 2026-12-06.  
> **Rule:** Preserve working v0.1 deterministic detection, canonicalization, HMAC, and matching logic without rewriting or duplicating it unnecessarily.

---

## 1. Classification Summary

| v0.1 File / Module | Lines | Role in v0.1 | v2.0 Classification | Rationale & Planned Handling |
|---|---:|---|---|---|
| `manifest.json` | 31 | MV3 manifest (`optional_host_permissions`, `activeTab`, `storage`, `scripting`, `webRequest`, `sidePanel`) | **Refactor in v2** | Keep core permissions (`no cookies`, `no webRequestBlocking`, `no broad mandatory host_permissions`). Add `alarms` permission only when implementing Phase 1 background batch uploader, and optional `http://127.0.0.1/*` host permission prompt for Developer Mode companion pairing. |
| `lib/core.js` | 270 | Candidate classifier, Shannon entropy, bounded `valueVariants`, `extractRequestCandidates`, WebCrypto HMAC-SHA-256, `isUnapprovedDestination`, `buildExposureAlert` | **Reuse unchanged (core logic) + Minor additive refactor** | **Do not rewrite** classification, canonicalization, request parsing (`100 KiB` strict UTF-8, depth `6`), or HMAC logic. Only minor additive updates needed: (1) calm `alert.title` wording (`"Potential credential exposure observed"`), and (2) optional pure helper to map sanitized alert → versioned `browser.exposure.observed` event envelope. |
| `content/scanner.js` | 220 | `ISOLATED`-world top-frame scanner for `localStorage`, `sessionStorage`, `document.cookie`, local HMAC-SHA-256, signature-deduped `TT_REGISTER_FINGERPRINTS` | **Reuse unchanged** | Already battle-tested across lifecycle, visibility/pageshow, logout snapshot replacement, and origin checks. Keep parity comment with `lib/core.js` intact; zero raw credentials leave content script. |
| `background/service-worker.js` | 550 | Session key/vault management, serialized `enqueue()` queues, `webRequest.onBeforeRequest` permission reconciliation, `inspectRequest`, `saveAlert`, `TT_TRUST_DESTINATION` | **Refactor in v2 (modularize + extend)** | Keep all existing session vault, queue serialization, permission reconciliation, and `inspectRequest` matching semantics intact. Extract/add clean modules in v2: (1) Developer Mode settings check, (2) sanitized `IndexedDB` outbox enqueue on alert creation when Developer Mode is enabled, (3) `chrome.alarms` batch uploader + pairing token storage (`chrome.storage.session`), and (4) trust-revocation message handler. |
| `ui/panel-helpers.js` | 79 | Pure UI helpers (`safeOrigin`, `filterAlertsForOrigin`, `isDestinationTrusted`, `normalizeSeverity`, `getFindingExplanation`, `NEXT_STEP_GUIDANCE`) | **Reuse unchanged + Extend** | Keep existing Personal Mode helpers untouched; add Developer Mode status/mode formatting helpers cleanly. |
| `ui/panel.html` | 74 | Side-panel semantic HTML skeleton | **Refactor in v2** | Preserve Personal Mode default layout. Add mode toggle / Developer Mode companion status & pairing section, trust-revocation control, and link/entry to Developer investigation view. |
| `ui/panel.js` | 581 | Side-panel controller, `refreshSeq` race guard, inline trust & clear confirmations, DOM builder without `innerHTML` | **Refactor in v2** | Keep `refreshSeq`, safe DOM creation (no `innerHTML`), and Personal Mode UX. Fix empty-state visibility interplay, add trust revocation, and add opt-in Developer Mode pairing/outbox status controls. |
| `ui/panel.css` | 135 | Dark theme styling (`#101411` / `#d1fb58`) | **Refactor in v2 (Bug fix + Extend)** | Fix `[hidden]` override bug on `.empty-state { display: flex; }` by adding `.empty-state[hidden] { display: none; }` (and explicit `[hidden]` rules for hidden flex/grid containers). Add styles for Developer Mode controls. |
| `demo/server.mjs` | 132 | Controlled local victim (`127.0.0.1:4173`) & metadata-only receiver (`127.0.0.1:4174`) covering P1–P5, P8–P9 | **Reuse unchanged + Extend in Phase 5** | Reuse as the foundation for the Phase 5 Exposure Replay Lab (keep `127.0.0.1` binding and metadata-only receiver logging; add replay scenarios for Base64/path/CORS/correlated lab fixtures as needed). |
| `tests/core.test.mjs` | ~900 | 25 unit tests for `lib/core.js` | **Reuse unchanged** | Keep all 25 assertions passing as regression suite (update title assertion only if `buildExposureAlert` title string is adjusted). |
| `tests/lifecycle.test.mjs` | ~500 | 7 tests for permission denial, tab isolation, navigation, SW sleep | **Reuse unchanged** | Keep all 7 tests passing in regression suite. |
| `tests/panel.test.mjs` | ~700 | 14 UI tests (safe DOM, `refreshSeq`, confirmations, accessibility) | **Reuse unchanged + Extend** | Keep all 14 tests passing; add explicit CSS/DOM check verifying `.empty-state` is hidden when alerts > 0. |
| `tests/webrequest-permissions.test.mjs` | ~350 | 9 hotfix tests for permission-aware `webRequest` observer | **Reuse unchanged** | Keep all 9 tests passing. |
| `tests/validation.test.mjs` | ~700 | 15 E2E pipeline tests (Tests A–O, P1–P10) | **Reuse unchanged** | Keep all 15 tests passing. |
| `tests/release.test.mjs` | 240 | 7 tests for manifest, permissions, zero-leak static check, release ZIP parity | **Keep in v0.1 / Adapt for v2** | **Important:** v0.1 `Phase 6 Test C` forbids `indexedDB` in v0.1 files, and `Phase 6 Test J` checks byte-for-byte parity with `../release/TokenTrace-0.1.0/`. Once v2 diverges from v0.1.0 on a `v2` branch/directory, v2 release tests will check v2's `TokenTrace-2.0.0.zip` and verify IndexedDB is used *only* for sanitized outbox records (never raw secrets/vault). |
| `docs/THREAT_MODEL.md`, `docs/PHASE_PLAN.md`, `docs/PHASE5_VALIDATION_REPORT.md`, `docs/FINAL_CHROME_ACCEPTANCE_REPORT.md` | — | v0.1 documentation and acceptance baseline | **Keep in v0.1** | Preserve untouched as historical v0.1.0 baseline records. Author all v2.0 specs in `docs/v2/` and `docs/ADR/`. |
| `package.json` | 14 | Zero-dependency Node test & demo scripts | **Reuse unchanged + Extend** | Keep zero third-party npm runtime dependencies in the extension (`extension/`). |

---

## 2. Explicit Duplication Guard

- **Single Detection Source of Truth:** `lib/core.js` remains the sole implementation of `extractRequestCandidates`, `valueVariants`, `hmacFingerprint`, `isUnapprovedDestination`, and `buildExposureAlert`. `content/scanner.js` keeps its minimal `ISOLATED`-world parity subset (since MV3 content scripts injected via `chrome.scripting.executeScript` without `web_accessible_resources` cannot import ES modules directly without bundling).
- **No Python Reimplementation of Browser Detection:** The Python companion MUST NOT reimplement browser credential scanning or HMAC matching; it ingests already-detected, sanitized `browser.exposure.observed` events from the extension and processes Zeek network metadata.

