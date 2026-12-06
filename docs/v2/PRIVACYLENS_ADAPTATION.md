# PrivacyLENS Adaptation Matrix

> **Inspected Read-Only Source:** `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens`  
> **Companion Matrix:** See [PRIVACYLENS_DOCKER_REUSE_MATRIX.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRIVACYLENS_DOCKER_REUSE_MATRIX.md) for the 14-point Docker/Zeek technical map.

---

## 1. Component-by-Component Decision Table

| Component / Pattern | PrivacyLENS Implementation | TokenTrace 2.0 Decision | Reason |
|---|---|---|---|
| **Docker Desktop + Zeek Container** | `Dockerfile.zeek` (`zeek/zeek:6.0.3`, `CMD ["-C", "-i", "eth0", "local"]`) + `docker-compose.yml` (`network_mode: host`, `cap_add: [NET_ADMIN, NET_RAW]`) | **Adopted & pinned in Phase 3** (`zeek/zeek@sha256:3e411089...`, Zeek `9.0.2`, `-w /zeek/logs`, `LogAscii::use_json=T`, `Log::default_rotation_interval=3600secs`) | Proven working on this host without VM/native-build friction; immutable digest pinning prevents unverified upgrades |
| **`privacylens.zeek` Script** | Custom Zeek script (`http`, `ssl`, `dns`) | **Adapted in Phase 3** ([tokentrace.zeek](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/network-sensor/zeek/tokentrace.zeek)) | Standard JSONL `conn`/`dns`/`ssl`/`http`/`weird` protocols only; raw URIs/cookies/bodies stripped by `normalizer.py` |
| **Shared Log Volume** | Named volume `zeek-logs` (`api` container reads `/zeek/logs`) | **Adapted to per-run Windows bind mount** (`%LOCALAPPDATA%\TokenTrace\zeek\runs\<run_id>\logs:/zeek/logs:rw`) | Windows Python cannot read WSL2 named volumes directly; dedicated TokenTrace paths avoid mixing with PrivacyLENS |
| **`ZeekLogParser` (`zeek_log_parser.py`)** | `parse_zeek_tsv`, `parse_zeek_json_lines`, `detect_cname_cloaking` | **Reused & hardened in Phase 3** (`infrastructure/zeek/parser.py`, `log_reader.py`, `normalizer.py`) | Retains PrivacyLENS class/methods; adds `1 MiB` line cap, rotated file support, atomic SQLite checkpoints, and strict Pydantic schema validation |
| **FastAPI Ingestion + SQLite** | `apps/api` FastAPI + Pydantic v2 + SQLAlchemy SQLite (`database.py`) | **Adopt & harden** | Harden PrivacyLENS's `0.0.0.0` / `allow_origins=["*"]` to `127.0.0.1` + pairing bearer auth + separate network-event authentication + Alembic |
| **IndexedDB Outbox & Batch Uploader** | Conceptual pattern in PrivacyLENS `ARCHITECTURE.md` (not coded in `privacylens-extension`) | **Adopt for Developer Mode** | Prevents MV3 service-worker sleep drops using sanitized `browser.exposure.observed` events + `chrome.alarms` |
| **`chrome.cookies` & DNR Blocking** | Used in `privacylens-extension` | **Reject absolutely** | Violates TokenTrace's non-negotiable security & observe-only invariants |
| **Ollama / Gemma 4 Container & Next.js / STGNN** | `Modelfile.gemma4`, `apps/dashboard`, `stgnn_engine.py` | **Reject / Defer** | Replace Gemma 4 container with opt-in Gemini API in companion; defer Next.js & STGNN |
| **Redis / Kafka / Celery / PostgreSQL / Standalone Ubuntu VM / Native Zeek** | Conceptual diagram items or superseded proposals | **Reject** | Unnecessary infrastructure bloat or superseded by Docker Desktop Zeek |
