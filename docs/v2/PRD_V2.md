# TokenTrace 2.0 — Product Requirements Document (PRD v2)

> **Status:** Phase 0 Corrected Baseline (Windows Host + PrivacyLENS-Style Docker Desktop Zeek)  
> **Positioning:** *TokenTrace 2.0 — Browser Security for Everyone. Deeper Security Intelligence for Developers.*

---

## 1. Product Identity and Modes

TokenTrace is a local-first browser and network security intelligence platform serving two audiences on **one unified deterministic detection engine**:

- **Personal Mode (Default):** Standalone Chrome MV3 extension for everyday users. Operates 100% independently without Python, Docker, Zeek, or Gemini. Plain-language warnings, honest uncertainty wording, practical security steps, and zero technical jargon.
- **Developer Mode (Explicit Opt-In):** Adds sanitized `IndexedDB` event outbox + `chrome.alarms` batch uploader → Windows FastAPI companion (`127.0.0.1`) + SQLite → Docker Desktop Zeek network observations (for container-routed/lab/Docker-proxied traffic) → deterministic 4-tier correlation → Exposure Replay Lab → opt-in Gemini investigation → sanitized exports.

## 2. Carried-Forward v0.1 Defects & Invariants

- **Carried-Forward v0.1 Fixes:** (1) `.empty-state[hidden] { display: none; }` CSS fix for `ui/panel.css:86`, (2) calibrated non-overstating `alert.title` in `lib/core.js:257`, (3) per-pair destination trust revocation UI, and (4) closing interactive Chrome E2E validation.
- **Preserved Security Invariants:** No `chrome.cookies`, no `webRequestBlocking`, no 16-byte sliding windows, no raw credential/body/query/HMAC-hash persistence, no claims of confirmed theft or compromise, and no AI in the detection path.
