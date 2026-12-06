# TokenTrace 12-hour execution plan

The project is intentionally a local-only Chrome extension. The first deliverable is a working detection vertical slice, not a production-ready credential protection suite.

| Phase | Scope | Status |
|---|---|---|
| 0. Threat model and scope freeze | Observable credential exposure, limits, no credential upload, no blocking claims | Complete |
| 1. Extension foundation | MV3 manifest, explicit optional host permission flow, side panel, service-worker coordination | Hardened (Phase 1); Chrome runtime check pending |
| 2. Local credential fingerprinting | Candidate discovery, bounded transformations, ephemeral HMAC-SHA-256 index, snapshot replacement on rescan | Hardened (Phase 2); Chrome runtime check pending |
| 3. Outbound request inspection | URL/query, form and bounded raw body (100 KiB strict UTF-8) parsing; top-frame/initiator attribution; exact fingerprint comparison; per-site trusted origins | Hardened (Phase 3); Chrome runtime check pending |
| 4. Evidence-first user interface | Sanitized alert records, plain-language explanations, trust action, limitations wording | Hardened (Phase 4 + diagnostic); Chrome runtime check pending |
| 5. Controlled validation | Local fake-token victim/receiver demo, parser/fingerprint/origin/alert unit tests | Automated suite PASS (70/70); real Chrome E2E pending manual verification |
| 6. Hardening and packaging | Real Chrome verification, edge cases, permission review, release packaging | Security hardening & RC package created (`0.1.0`); real Chrome E2E still pending manual verification |

## Time allocation target

- 0:00–1:00 — scope and threat model
- 1:00–3:00 — extension shell and monitoring permissions
- 3:00–5:00 — credential candidate discovery and HMAC vault
- 5:00–7:00 — outbound request parser and matching
- 7:00–8:00 — origin trust and alert evidence
- 8:00–10:00 — side-panel UX and incident details
- 10:00–11:00 — controlled test harness and unit tests
- 11:00–12:00 — browser validation, fixes and demo rehearsal

## Current verification

- Node unit & integration tests (`npm test`): Phase 6 hardening, dependency hygiene, and release-package integrity suite passing (see test run summary).
- JavaScript syntax checks (`node --check`): passing across all `.js`/`.mjs` files.
- Manifest JSON parse & CSP check: passing.
- Demo HTTP server (`demo/server.mjs`): verified on loopback ports `4273`/`4274` (scenarios P1–P5, P8–P9; metadata-only logging).
- Release candidate package: `scratch/release/TokenTrace-0.1.0` and `scratch/release/TokenTrace-0.1.0.zip` created and integrity-verified.
- Full Chrome extension runtime: **BLOCKED / NOT YET VERIFIED** in a real interactive Chrome session (see `README.md` and `docs/PHASE5_VALIDATION_REPORT.md`).
