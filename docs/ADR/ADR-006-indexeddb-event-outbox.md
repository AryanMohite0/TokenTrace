# ADR-006: IndexedDB Event Outbox and Chrome Alarms Batch Uploader

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
MV3 service workers suspend when idle, and the Windows FastAPI companion may not be running when Developer Mode detects an exposure.

## Decision
Use a persistent **IndexedDB outbox** (Developer Mode only) storing strictly sanitized `browser.exposure.observed` events (`<= 500` events, `<= 16 KiB`/event, `7d` expiry), drained in bounded batches (`<= 100` events, `<= 256 KiB`) by a **`chrome.alarms`** uploader with exponential backoff + jitter and ack-driven deletion.

## Alternatives Considered
1. **In-memory queue:** Lost on MV3 service-worker sleep.
2. **Aggressive `setInterval` polling:** Violates MV3 lifecycle efficiency.

## Consequences
- Personal Mode never writes to IndexedDB.
- Zero raw credentials, 64-hex hashes, query strings, request bodies, or cookies ever enter IndexedDB.

## Conditions for Reconsideration
- Replacement of loopback HTTP by Chrome Native Messaging in a future release.
