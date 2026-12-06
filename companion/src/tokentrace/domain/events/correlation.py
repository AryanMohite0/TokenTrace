"""Strict Pydantic v2 models for deterministic Phase 4 exposure correlation."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tokentrace.domain.events.browser_exposure import (
    CONTROL_CHAR_RE,
    HEX_64_RE,
    JWT_LIKE_RE,
    UTC_ISO_RE,
)
from tokentrace.domain.events.network_observation import SAFE_TOKEN_RE, CaptureScopeLiteral

CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
UNSAFE_EXPLANATION_URL_RE = re.compile(r"https?://[^\s]*[?#]", re.IGNORECASE)
UNSAFE_EXPLANATION_SECRET_RE = re.compile(
    r"(?:\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}|(?:Authorization|Cookie|Set-Cookie)\s*:)",
    re.IGNORECASE,
)

MAX_CANDIDATE_RUN_IDS = 20
MAX_CANDIDATE_ZEEK_UIDS = 20
MAX_CANDIDATE_NETWORK_EVENT_IDS = 50


class CorrelationOutcome(str, Enum):
    CORRELATED = "correlated"
    AMBIGUOUS = "ambiguous"
    UNCORRELATED = "uncorrelated"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    OUTSIDE_CAPTURE_SCOPE = "outside_capture_scope"
    NETWORK_TELEMETRY_UNAVAILABLE = "network_telemetry_unavailable"


EvidenceStatusLiteral = Literal["active", "source_expired", "not_applicable"]


def validate_canonical_uuid(value: object) -> object:
    if isinstance(value, UUID):
        if value.version not in {1, 2, 3, 4, 5}:
            raise ValueError("UUID must be a canonical v1-v5 UUID.")
        return value
    if not isinstance(value, str) or not CANONICAL_UUID_RE.fullmatch(value):
        raise ValueError("UUID must be a canonical hyphenated v1-v5 UUID string.")
    parsed = UUID(value)
    if parsed.version not in {1, 2, 3, 4, 5}:
        raise ValueError("UUID must be a canonical v1-v5 UUID.")
    return value


def validate_safe_token(value: str) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= 64):
        raise ValueError("Identifier or signal token must be between 1 and 64 characters.")
    if CONTROL_CHAR_RE.search(value) or HEX_64_RE.search(value) or JWT_LIKE_RE.search(value):
        raise ValueError("Forbidden control, 64-hex, or JWT-like pattern in token field.")
    if not SAFE_TOKEN_RE.fullmatch(value):
        raise ValueError("Token contains characters outside allowed [A-Za-z0-9._:-] set.")
    return value


def validate_safe_explanation(value: str) -> str:
    if CONTROL_CHAR_RE.search(value):
        raise ValueError("Forbidden control characters in explanation.")
    if HEX_64_RE.search(value):
        raise ValueError("Forbidden 64-hex fingerprint pattern in explanation.")
    if JWT_LIKE_RE.search(value):
        raise ValueError("Forbidden JWT-like value in explanation.")
    if UNSAFE_EXPLANATION_SECRET_RE.search(value) or UNSAFE_EXPLANATION_URL_RE.search(value):
        raise ValueError("Forbidden secret header or full query/fragment URL in explanation.")
    return value


class CorrelationProducerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    component: Literal["correlation-engine"] = "correlation-engine"
    version: Literal["2.0.0"] = "2.0.0"


class CorrelationProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_version: Literal["1.0"] = "1.0"
    time_window_seconds: int = Field(ge=1, le=300)
    evidence_status: EvidenceStatusLiteral = "active"
    candidates_truncated: bool = False
    matched_signals: list[str] = Field(default_factory=list, max_length=16)
    unavailable_fields: list[str] = Field(default_factory=list, max_length=16)
    contradictions: list[str] = Field(default_factory=list, max_length=16)
    candidate_count: int = Field(ge=0)
    candidate_run_ids: list[str] = Field(default_factory=list, max_length=MAX_CANDIDATE_RUN_IDS)
    candidate_zeek_uids: list[str] = Field(default_factory=list, max_length=MAX_CANDIDATE_ZEEK_UIDS)
    candidate_network_event_ids: list[UUID] = Field(
        default_factory=list,
        max_length=MAX_CANDIDATE_NETWORK_EVENT_IDS,
    )
    explanation: str = Field(min_length=1, max_length=512)

    @field_validator(
        "matched_signals",
        "unavailable_fields",
        "contradictions",
        "candidate_run_ids",
        "candidate_zeek_uids",
    )
    @classmethod
    def check_list_items(cls, values: list[str]) -> list[str]:
        return [validate_safe_token(v) for v in values]

    @field_validator("candidate_network_event_ids", mode="before")
    @classmethod
    def check_network_event_uuids(cls, values: object) -> object:
        if not isinstance(values, list):
            return values
        return [validate_canonical_uuid(item) for item in values]

    @field_validator("explanation")
    @classmethod
    def check_explanation(cls, value: str) -> str:
        return validate_safe_explanation(value)


class ExposureCorrelationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    correlation_id: UUID
    event_type: Literal["exposure.correlation.created"] = "exposure.correlation.created"
    evaluated_at: datetime
    producer: CorrelationProducerModel = Field(default_factory=CorrelationProducerModel)
    browser_event_id: UUID
    zeek_run_id: str | None = Field(default=None, min_length=1, max_length=64)
    outcome: CorrelationOutcome
    capture_scope: CaptureScopeLiteral
    provenance: CorrelationProvenance

    @field_validator("correlation_id", "browser_event_id", mode="before")
    @classmethod
    def check_uuid_fields(cls, value: object) -> object:
        return validate_canonical_uuid(value)

    @field_validator("zeek_run_id")
    @classmethod
    def check_zeek_run_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_safe_token(value)

    @field_validator("evaluated_at", mode="before")
    @classmethod
    def check_utc_iso(cls, value: object) -> object:
        if isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("evaluated_at must be a timezone-aware datetime.")
            return value.astimezone(timezone.utc)
        if not isinstance(value, str) or not UTC_ISO_RE.fullmatch(value):
            raise ValueError("evaluated_at must be a UTC ISO-8601 timestamp ending with 'Z'.")
        return value

    @field_validator("evaluated_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("evaluated_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)
