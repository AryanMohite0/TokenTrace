# TokenTrace 2.0 — Test Strategy

> **Rule:** Report actual observed results (`PASS` / `FAIL` / `BLOCKED` / `NOT RUN`). Never treat static fixtures as proof of live host traffic capture.

## Phase 0–8 Test Gates
- **Phase 0:** v0.1 `npm test` (`77/77`), Docker readiness (`Test A`), Zeek startup (`Test B`), shared volume (`Test C`), Windows host vs. container traffic visibility (`Tests D & E`), live Zeek `ZeekLogParser` (`Test F`), privacy (`Test G`), failure handling (`Test H`), cleanup (`Test J`).
- **Phase 1:** IndexedDB outbox bounds & forbidden-field rejection, `chrome.alarms` retry/ack, `.empty-state[hidden]` CSS fix, calibrated alert title.
- **Phase 2:** `127.0.0.1` FastAPI pairing/Bearer auth, independent network-event auth, `event_id` idempotency, SQLite/Alembic migrations, retention pruning.
- **Phase 3:** Docker Desktop Zeek compose profile (`--network host`, `cap_add: NET_ADMIN, NET_RAW`, `-w /zeek/logs`, `LogAscii::use_json=T`), Windows `ZeekLogParser` streaming reader on bind mount, rotation/cleanup, missing-Docker & malformed-log resilience.
- **Phase 4:** Network normalization + 4-tier correlation + mandatory false-correlation tests + honest `traffic_outside_docker_capture_scope` handling.
- **Phase 5:** Exposure Replay Lab (routed/containerized lab traffic → Zeek → correlation).
- **Phase 6:** Opt-in Gemini consent gate, prompt-injection resistance on untrusted Zeek fields, Pydantic validation & evidence-ID verification.
- **Phase 7–8:** Personal Mode standalone (Docker & Python off), Developer Mode workflows, trust revocation, sanitized exports, benchmarks, real Chrome E2E.
