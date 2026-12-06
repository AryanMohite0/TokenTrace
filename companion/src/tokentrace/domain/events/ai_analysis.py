"""Strict Pydantic v2 domain models and integrity validators for Phase 6 Gemini Copilot."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tokentrace.domain.events.browser_exposure import (
    CONTROL_CHAR_RE,
    HEX_64_RE,
    JWT_LIKE_RE,
    UTC_ISO_RE,
)
from tokentrace.domain.events.correlation import (
    validate_canonical_uuid,
    validate_safe_explanation,
    validate_safe_token,
)
from tokentrace.domain.events.network_observation import CaptureScopeLiteral

DIGEST_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")

DeterministicOutcomeLiteral = Literal[
    "correlated",
    "ambiguous",
    "uncorrelated",
    "insufficient_evidence",
    "outside_capture_scope",
    "network_telemetry_unavailable",
    "not_evaluated",
]

EvidenceAssessmentLiteral = Literal[
    "confirmed_exfiltration_candidate",
    "ambiguous_correlation",
    "outside_docker_capture_scope",
    "insufficient_evidence",
    "browser_only_exposure",
    "telemetry_unavailable",
]

ALLOWED_ASSESSMENTS_BY_OUTCOME: dict[str, frozenset[str]] = {
    "correlated": frozenset(
        {
            "confirmed_exfiltration_candidate",
            "ambiguous_correlation",
            "insufficient_evidence",
            "browser_only_exposure",
        }
    ),
    "ambiguous": frozenset(
        {
            "ambiguous_correlation",
            "insufficient_evidence",
            "browser_only_exposure",
        }
    ),
    "outside_capture_scope": frozenset(
        {
            "outside_docker_capture_scope",
            "browser_only_exposure",
            "insufficient_evidence",
        }
    ),
    "insufficient_evidence": frozenset(
        {
            "insufficient_evidence",
            "browser_only_exposure",
        }
    ),
    "uncorrelated": frozenset(
        {
            "browser_only_exposure",
            "insufficient_evidence",
        }
    ),
    "network_telemetry_unavailable": frozenset(
        {
            "telemetry_unavailable",
            "insufficient_evidence",
            "browser_only_exposure",
        }
    ),
    "not_evaluated": frozenset(
        {
            "insufficient_evidence",
            "browser_only_exposure",
        }
    ),
}


def sanitize_untrusted_text(value: str | None, *, max_len: int = 128) -> str | None:
    """Collapse control characters and truncate untrusted Zeek DNS/SNI/Host strings."""
    if value is None:
        return None
    cleaned = CONTROL_CHAR_RE.sub(" ", str(value))
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return None
    if HEX_64_RE.search(cleaned) or JWT_LIKE_RE.search(cleaned):
        return "[REDACTED_SENSITIVE_PATTERN]"
    if len(cleaned) > max_len:
        return f"{cleaned[: max_len - 3]}..."
    return cleaned


def wrap_untrusted_wire_string(value: str | None, *, max_len: int = 128) -> str | None:
    """Wrap sanitized untrusted network strings inside explicit data delimiters for Gemini."""
    sanitized = sanitize_untrusted_text(value, max_len=max_len)
    if sanitized is None:
        return None
    safe_inner = sanitized.replace("<<UNTRUSTED_WIRE_DATA:", "").replace(">>", "").strip()
    return f"<<UNTRUSTED_WIRE_DATA:{safe_inner}>>"


def validate_safe_prose(value: str, *, max_len: int = 800) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected text string.")
    stripped = value.strip()
    if not (1 <= len(stripped) <= max_len):
        raise ValueError(f"Text must be between 1 and {max_len} characters.")
    return validate_safe_explanation(stripped)


class GeminiInterpretationPayload(BaseModel):
    """Schema requested directly from Gemini and strictly validated locally."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str = Field(min_length=1, max_length=800)
    evidence_assessment: EvidenceAssessmentLiteral
    uncertainty_notes: list[str] = Field(default_factory=list, max_length=8)
    recommended_next_steps: list[str] = Field(default_factory=list, max_length=6)
    cited_evidence_ids: list[str] = Field(min_length=1, max_length=32)

    @field_validator("summary")
    @classmethod
    def check_summary(cls, value: str) -> str:
        return validate_safe_prose(value, max_len=800)

    @field_validator("uncertainty_notes")
    @classmethod
    def check_uncertainty_notes(cls, values: list[str]) -> list[str]:
        return [validate_safe_prose(item, max_len=300) for item in values]

    @field_validator("recommended_next_steps")
    @classmethod
    def check_next_steps(cls, values: list[str]) -> list[str]:
        return [validate_safe_prose(item, max_len=300) for item in values]

    @field_validator("cited_evidence_ids")
    @classmethod
    def check_cited_ids(cls, values: list[str]) -> list[str]:
        deduped: list[str] = []
        seen: set[str] = set()
        for raw in values:
            cleaned = validate_safe_token(raw)
            if cleaned not in seen:
                seen.add(cleaned)
                deduped.append(cleaned)
        if not deduped:
            raise ValueError("At least one valid cited_evidence_id is required.")
        return deduped


class AiAnalysisProducerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    component: Literal["gemini-copilot"] = "gemini-copilot"
    version: Literal["2.0.0"] = "2.0.0"


class AiAnalysisCompletedEvent(BaseModel):
    """Canonical `ai.analysis.completed` v1.0 event validated before SQLite persistence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    analysis_id: UUID
    event_type: Literal["ai.analysis.completed"] = "ai.analysis.completed"
    generated_at: datetime
    producer: AiAnalysisProducerModel = Field(default_factory=AiAnalysisProducerModel)
    browser_event_id: UUID
    correlation_id: UUID | None = None
    consent_granted_at: datetime
    preview_digest: str
    model_name: str = Field(min_length=1, max_length=64)
    deterministic_outcome: DeterministicOutcomeLiteral
    capture_scope: CaptureScopeLiteral
    provider_status: Literal["completed"] = "completed"
    interpretation: GeminiInterpretationPayload

    @field_validator("analysis_id", "browser_event_id", mode="before")
    @classmethod
    def check_uuid_field(cls, value: object) -> object:
        return validate_canonical_uuid(value)

    @field_validator("correlation_id", mode="before")
    @classmethod
    def check_optional_uuid(cls, value: object) -> object:
        if value is None:
            return None
        return validate_canonical_uuid(value)

    @field_validator("generated_at", "consent_granted_at", mode="before")
    @classmethod
    def check_utc_iso(cls, value: object) -> object:
        if isinstance(value, str) and not UTC_ISO_RE.fullmatch(value):
            raise ValueError("Timestamp must be strict UTC ISO-8601 ending in 'Z'.")
        return value

    @field_validator("generated_at", "consent_granted_at")
    @classmethod
    def ensure_utc_dt(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Timestamp must include UTC timezone.")
        return value.astimezone(timezone.utc)

    @field_validator("preview_digest")
    @classmethod
    def check_digest(cls, value: str) -> str:
        if not isinstance(value, str) or not DIGEST_SHA256_RE.fullmatch(value):
            raise ValueError("preview_digest must be a lowercase 64-hex SHA-256 digest.")
        return value

    @field_validator("model_name")
    @classmethod
    def check_model_name(cls, value: str) -> str:
        if not isinstance(value, str) or not MODEL_NAME_RE.fullmatch(value):
            raise ValueError("Invalid model_name.")
        return value

    @model_validator(mode="after")
    def verify_non_escalation(self) -> "AiAnalysisCompletedEvent":
        allowed = ALLOWED_ASSESSMENTS_BY_OUTCOME[self.deterministic_outcome]
        if self.interpretation.evidence_assessment not in allowed:
            raise ValueError(
                f"AI evidence_assessment {self.interpretation.evidence_assessment!r} cannot escalate "
                f"deterministic_outcome {self.deterministic_outcome!r}."
            )
        return self


def verify_interpretation_evidence_ids(
    interpretation: GeminiInterpretationPayload,
    allowed_evidence_ids: set[str] | frozenset[str],
) -> None:
    """Verify every AI-cited ID exists in the deterministic sanitized preview."""
    unknown = [eid for eid in interpretation.cited_evidence_ids if eid not in allowed_evidence_ids]
    if unknown:
        raise ValueError(
            f"AI interpretation cited unknown or out-of-scope evidence IDs: {', '.join(unknown[:5])}"
        )

