# ADR-002: Python FastAPI Companion

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
TokenTrace 2.0 needs a Windows-hosted backend for authenticated browser and network ingestion, `ZeekLogParser` log streaming, deterministic correlation, SQLite ORM/migrations, and optional Gemini calls, reusing PrivacyLENS's FastAPI + Pydantic + SQLAlchemy stack.

## Decision
Use **Python (3.12+)** with **FastAPI**, **Pydantic v2**, **SQLAlchemy 2**, **Alembic**, **pytest**, and the **Google GenAI Python SDK** on Windows. Do not introduce Go or a separate Node backend.

## Alternatives Considered
1. **Go backend:** Rejected to reuse PrivacyLENS's `ZeekLogParser` and keep all backend/correlation/AI code in Python.
2. **Node.js backend:** Rejected because PrivacyLENS already validates FastAPI + Pydantic v2 + SQLAlchemy 2 + Python Zeek parsing.

## Consequences
- Direct reuse of `ZeekLogParser` logic on Windows (`Python 3.13` + `fastapi 0.141.1`, `pydantic 2.13.5`, `uvicorn 0.53.0` already verified on host).

## Conditions for Reconsideration
- Critical performance bottlenecks in Python JSONL streaming unsolvable after benchmarking.
