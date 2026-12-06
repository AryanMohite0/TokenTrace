# ADR-008: Unified Detection Engine Serving Personal and Developer Modes

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
TokenTrace serves non-technical everyday users (Personal Mode) and AppSec/developers (Developer Mode).

## Decision
Maintain **one unified deterministic browser detection and evidence engine**, with **Personal Mode (default, standalone)** and **Developer Mode (explicit opt-in, Windows companion + Docker Zeek + optional Gemini)** layered cleanly on top.

## Alternatives Considered
1. **Two separate extensions:** Rejected due to duplicated logic and drift.
2. **Always-on Docker/companion:** Rejected because everyday users must not require Docker Desktop, Python, or Zeek.

## Consequences
- Personal Mode remains fully functional with Docker Desktop, Python, Zeek, and Gemini completely off or uninstalled.

## Conditions for Reconsideration
- Fundamental divergence between consumer extension constraints and enterprise requirements.
