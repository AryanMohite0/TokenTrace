"""Strict Pydantic v2 models aligned with shared/contracts/browser-exposure.v1.schema.json."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_EVENT_BYTES = 16 * 1024
MAX_BATCH_EVENTS = 100

HEX_64_RE = re.compile(r"[a-f0-9]{64}", re.IGNORECASE)
JWT_LIKE_RE = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")


def validate_exact_http_origin(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) < 10 or len(value) > 512:
        raise ValueError("Origin must be an exact HTTP/HTTPS origin string.")
    if any(ch in value for ch in ("?", "#", "@", " ", "\t", "\r", "\n")):
        raise ValueError("Origin must not contain query, fragment, credentials, or whitespace.")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Origin scheme must be http or https.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Origin must contain a valid hostname without credentials.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Origin must not contain path, query, or fragment.")
    # Reject explicit trailing slash or default ports that alter exact origin canonicalization
    if value.endswith("/"):
        raise ValueError("Origin must not contain trailing slash.")
    if (parsed.scheme == "http" and parsed.port == 80) or (parsed.scheme == "https" and parsed.port == 443):
        raise ValueError("Origin must not include default port.")
    host_part = parsed.hostname
    if ":" in host_part and not host_part.startswith("["):
        host_part = f"[{host_part}]"
    canonical = f"{parsed.scheme}://{host_part}" + (f":{parsed.port}" if parsed.port is not None else "")
    if canonical != value:
        raise ValueError("Origin must already be in canonical exact-origin form.")
    return canonical


def _assert_safe_string(value: str, *, allow_multi_label_host: bool = False) -> None:
    if HEX_64_RE.search(value):
        raise ValueError("Forbidden 64-hex fingerprint pattern.")
    if CONTROL_CHAR_RE.search(value):
        raise ValueError("Forbidden control character.")
    if "?" in value or "#" in value or "@" in value:
        raise ValueError("Forbidden URL/credential delimiter.")
    if not allow_multi_label_host and JWT_LIKE_RE.search(value):
        raise ValueError("Forbidden JWT-like value.")


class ProducerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    component: Literal["chrome-extension"]
    version: Literal["2.0.0"]


class BrowserExposurePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_origin: str = Field(min_length=10, max_length=512)
    destination_origin: str = Field(min_length=10, max_length=512)
    request_method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"]
    candidate_source: Literal["localStorage", "sessionStorage", "document.cookie"]
    candidate_kind: Literal["auth_named", "jwt_shaped", "high_entropy_candidate"]
    candidate_label: Literal[
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "jwt",
        "session_credential",
        "high_entropy_value",
        "credential_value",
    ]
    match_type: Literal["exact_hmac_fingerprint", "exact_canonicalized_match"]

    @field_validator("source_origin", "destination_origin")
    @classmethod
    def check_exact_origin(cls, value: str) -> str:
        _assert_safe_string(value, allow_multi_label_host=True)
        return validate_exact_http_origin(value)

    @field_validator(
        "request_method",
        "candidate_source",
        "candidate_kind",
        "candidate_label",
        "match_type",
    )
    @classmethod
    def check_safe_enum_strings(cls, value: str) -> str:
        _assert_safe_string(value, allow_multi_label_host=False)
        return value


class BrowserExposureEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    event_id: UUID
    event_type: Literal["browser.exposure.observed"]
    occurred_at: datetime
    producer: ProducerModel
    payload: BrowserExposurePayload

    @field_validator("occurred_at", mode="before")
    @classmethod
    def check_utc_iso_string(cls, value: object) -> object:
        if not isinstance(value, str) or not UTC_ISO_RE.fullmatch(value):
            raise ValueError("occurred_at must be a UTC ISO-8601 timestamp ending with 'Z'.")
        return value

    @field_validator("occurred_at")
    @classmethod
    def normalize_utc_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("occurred_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @field_validator("event_id", mode="before")
    @classmethod
    def check_uuid_version(cls, value: object) -> object:
        if isinstance(value, UUID):
            return value
        if not isinstance(value, str):
            raise ValueError("event_id must be a canonical UUID string.")
        parsed = UUID(value)
        if str(parsed).lower() != value.lower() or parsed.version not in {1, 2, 3, 4, 5}:
            raise ValueError("event_id must be a canonical v1-v5 UUID.")
        return value

    @model_validator(mode="after")
    def check_serialized_event_size(self) -> "BrowserExposureEvent":
        encoded = json.dumps(self.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_EVENT_BYTES:
            raise ValueError(f"Event exceeds maximum serialized size ({len(encoded)} > {MAX_EVENT_BYTES}).")
        return self


class RejectedEventDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index: int
    event_id: str | None = None
    code: str
    reason: str


class BrowserObservationBatchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Literal["accepted", "partially_accepted", "permanent_rejection"]
    acceptedEventIds: list[str]
    rejected: list[RejectedEventDetail] = Field(default_factory=list)
    duplicateCount: int = 0
    errorCode: str | None = None

