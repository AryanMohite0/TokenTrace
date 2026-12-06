# ADR-003: SQLite Local Storage

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
PrivacyLENS's diagram mentions PostgreSQL/SQLite, while its actual checked-in `apps/api/app/models/database.py` uses **SQLite** via SQLAlchemy. TokenTrace 2.0 targets local-first Windows workstations.

## Decision
Use **SQLite** with **SQLAlchemy 2** and **Alembic** migrations initially. Reject PostgreSQL, Redis, Kafka, and OpenSearch unless a measured requirement arises.

## Alternatives Considered
1. **PostgreSQL:** Rejected for initial local-first deployment to avoid database server installation and administration.
2. **Flat JSON files:** Rejected due to poor correlation query performance and lack of transactional idempotency guarantees.

## Consequences
- Zero external DB server; WAL mode + short transactions handle concurrent browser and VM batch writes cleanly.
- Stored under user-ACL-protected `%LOCALAPPDATA%\TokenTrace\data\`.

## Conditions for Reconsideration
- Multi-user shared deployment or measured SQLite write contention beyond tuned WAL capacity.
