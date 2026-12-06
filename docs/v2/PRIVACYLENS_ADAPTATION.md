# PrivacyLENS Adaptation Matrix

> **Inspected Read-Only Source:** `C:\Users\ACER ASPIRE 5\OneDrive\Desktop\PrivacyLens`  
> **Companion Matrix:** See [PRIVACYLENS_DOCKER_REUSE_MATRIX.md](file:///C:/Users/ACER%20ASPIRE%205/.gemini/antigravity/scratch/TokenTrace/docs/v2/PRIVACYLENS_DOCKER_REUSE_MATRIX.md) for the 14-point Docker/Zeek technical map.

---

## 1. Component-by-Component Decision Table

| Component / Pattern | PrivacyLENS Implementation | TokenTrace 2.0 Decision | Reason |
|---|---|---|---|
| **Docker Desktop + Zeek Container** | `Dockerfile.zeek` (`zeek/zeek:6.0.3`, `CMD ["-C", "-i", "eth0", "local"]`) + `docker-compose.yml` (`network_mode: host`, `cap_add: [NET_ADMIN, NET_RAW]`) | **Adopt** (with `-w /zeek/logs`, `LogAscii::use_json=T`, rotation, and explicit visibility scope) | Proven working on this host (`zeek/zeek:latest` `9.0.2` tested live in Phase 0) without VM/native-build friction |
| **`privacylens.zeek` Script** | Custom Zeek script (`http`, `ssl`, `dns`) | **Adapt** | Reuse protocol-hook pattern for metadata-only `conn`/`dns`/`ssl`/`http`/`weird` JSONL; omit raw URIs/secrets |
| **Shared Log Volume** | Named volume `zeek-logs` (`api` container reads `/zeek/logs`) | **Adapt to Windows bind mount** (`%LOCALAPPDATA%\TokenTrace\zeek-logs:/zeek/logs`) | Windows Python cannot access WSL2-internal named volumes directly; bind mount avoids adding a second parser microservice container |
| **`ZeekLogParser` (`zeek_log_parser.py`)** | `parse_zeek_tsv`, `parse_zeek_json_lines`, `detect_cname_cloaking` | **Reuse & harden** | Reused directly and verified on live Docker Zeek JSONL output (`Test F`); add streaming line limit (`1 MiB`), field allowlist, and `event_id` generation |
| **FastAPI Ingestion + SQLite** | `apps/api` FastAPI + Pydantic v2 + SQLAlchemy SQLite (`database.py`) | **Adopt & harden** | Harden PrivacyLENS's `0.0.0.0` / `allow_origins=["*"]` to `127.0.0.1` + pairing bearer auth + separate network-event authentication + Alembic |
| **IndexedDB Outbox & Batch Uploader** | Conceptual pattern in PrivacyLENS `ARCHITECTURE.md` (not coded in `privacylens-extension`) | **Adopt for Developer Mode** | Prevents MV3 service-worker sleep drops using sanitized `browser.exposure.observed` events + `chrome.alarms` |
| **`chrome.cookies` & DNR Blocking** | Used in `privacylens-extension` | **Reject absolutely** | Violates TokenTrace's non-negotiable security & observe-only invariants |
| **Ollama / Gemma 4 Container & Next.js / STGNN** | `Modelfile.gemma4`, `apps/dashboard`, `stgnn_engine.py` | **Reject / Defer** | Replace Gemma 4 container with opt-in Gemini API in companion; defer Next.js & STGNN |
| **Redis / Kafka / Celery / PostgreSQL / Standalone Ubuntu VM / Native Zeek** | Conceptual diagram items or superseded proposals | **Reject** | Unnecessary infrastructure bloat or superseded by Docker Desktop Zeek |
