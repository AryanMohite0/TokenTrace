# ADR-001: Modular Monolith Architecture

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
TokenTrace 2.0 integrates a Windows Chrome MV3 extension, a Windows Python FastAPI companion, SQLite, a Docker Desktop Zeek container (PrivacyLENS pattern), and optional Gemini analysis. Introducing a second microservice just for log parsing or distributed brokers adds unnecessary complexity.

## Decision
Implement the Windows companion (`companion/src/tokentrace/`) as a **single-process modular monolith** (`api/` → `application/` → `domain/` ← `infrastructure/` + bounded `workers/`), reading Zeek logs via an internal `ZeekLogParser` module from a dedicated Windows bind mount, paired with the single Docker Desktop Zeek container.

## Alternatives Considered
1. **Separate Python log-parser container / microservice fleet:** Rejected to avoid an extra container and microservice boundary when a verified Windows bind mount lets the single companion stream logs directly.
2. **Extension-only architecture:** Rejected because Zeek log ingestion, SQLite correlation, and server-side Gemini key isolation require the Python companion.

## Consequences
- One FastAPI process, one SQLite database, and one Docker Zeek sensor container.
- Clear internal separation between browser-event and network-event ingestion modules.

## Conditions for Reconsideration
- Measured bind-mount I/O bottlenecks requiring an in-Docker parser forwarding to Windows FastAPI.
