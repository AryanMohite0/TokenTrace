# ADR-007: Opt-In Gemini Investigation Copilot

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-06

## Context
Users and developers benefit from plain-language incident synthesis and hypothesis generation, but automatic cloud LLM calls or LLM-driven detection violate privacy and determinism requirements.

## Decision
Integrate the **Gemini API** solely in the Windows Python companion (`google-genai` SDK) as a **per-request, explicitly consented Copilot**:
`Incident selected → Sanitized evidence preview → Explicit consent → Gemini request → Pydantic validation → Evidence ID verification → Display`.

## Alternatives Considered
1. **Local Ollama/vLLM container (PrivacyLENS Gemma 4 pattern):** Rejected to avoid Docker/GPU bloat.
2. **Extension-side Gemini API calls:** Rejected to keep API keys out of Chrome extension code/storage.

## Consequences
- Gemini never determines detection or correlation, cannot block/modify policies, receives zero raw secrets/bodies/PCAPs, and treats network-derived strings as untrusted prompt-injection risks.

## Conditions for Reconsideration
- Lightweight CPU-only local SLMs becoming practical on standard Windows laptops without containers.
