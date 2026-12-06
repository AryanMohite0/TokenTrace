"""Strict Pydantic v2 models aligned with shared/contracts/network-*.v1.schema.json."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Literal, Union
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tokentrace.domain.events.browser_exposure import (
    CONTROL_CHAR_RE,
    HEX_64_RE,
    JWT_LIKE_RE,
    UTC_ISO_RE,
)

CaptureScopeLiteral = Literal[
    "docker_visible_traffic",
    "container_originated_traffic",
    "windows_host_outside_capture_scope",
    "unknown_capture_scope",
]

NetworkEventTypeLiteral = Literal[
    "network.connection.observed",
    "network.dns.observed",
    "network.tls.observed",
    "network.http.observed",
    "network.protocol_anomaly.observed",
]

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._\[\]:-]+$")


def _validate_safe_text(value: str, *, allow_multi_label_host: bool = False) -> str:
    if CONTROL_CHAR_RE.search(value) or "?" in value or "#" in value or "@" in value:
        raise ValueError("Forbidden control or URI delimiter characters.")
    if HEX_64_RE.search(value):
        raise ValueError("Forbidden 64-hex fingerprint pattern.")
    if not allow_multi_label_host and JWT_LIKE_RE.search(value):
        raise ValueError("Forbidden JWT-like value.")
    return value


def sanitize_hostname(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 255:
        return None
    # Strip port if Host header includes :port
    if ":" in cleaned and not cleaned.startswith("["):
        host_only, maybe_port = cleaned.rsplit(":", 1)
        if maybe_port.isdigit():
            cleaned = host_only
    if not cleaned or "/" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned:
        return None
    if CONTROL_CHAR_RE.search(cleaned) or HEX_64_RE.search(cleaned):
        return None
    if not SAFE_HOST_RE.fullmatch(cleaned):
        return None
    return cleaned


def validate_ip_string(value: str) -> str:
    ip_obj = ipaddress.ip_address(value.strip())
    return str(ip_obj)


class NetworkProducerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    component: Literal["docker-zeek-parser"]
    version: Literal["2.0.0"]


class _BaseNetworkEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"]
    event_id: UUID
    occurred_at: datetime
    producer: NetworkProducerModel
    zeek_run_id: str = Field(min_length=1, max_length=64)
    sensor_id: str = Field(min_length=1, max_length=64)
    capture_interface: str = Field(min_length=1, max_length=32)
    capture_scope: CaptureScopeLiteral

    @field_validator("occurred_at", mode="before")
    @classmethod
    def check_utc_iso(cls, value: object) -> object:
        if not isinstance(value, str) or not UTC_ISO_RE.fullmatch(value):
            raise ValueError("occurred_at must be a UTC ISO-8601 timestamp ending with 'Z'.")
        return value

    @field_validator("occurred_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("occurred_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @field_validator("event_id", mode="before")
    @classmethod
    def check_uuid(cls, value: object) -> object:
        if isinstance(value, UUID):
            return value
        if not isinstance(value, str):
            raise ValueError("event_id must be a canonical UUID string.")
        parsed = UUID(value)
        if str(parsed).lower() != value.lower() or parsed.version not in {1, 2, 3, 4, 5}:
            raise ValueError("event_id must be a canonical v1-v5 UUID.")
        return value

    @field_validator("zeek_run_id", "sensor_id", "capture_interface")
    @classmethod
    def check_ids(cls, value: str) -> str:
        _validate_safe_text(value)
        if not SAFE_TOKEN_RE.fullmatch(value):
            raise ValueError("Identifier contains unsafe characters.")
        return value


class NetworkConnectionPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_uid: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(min_length=3, max_length=45)
    source_port: int = Field(ge=0, le=65535)
    destination_ip: str = Field(min_length=3, max_length=45)
    destination_port: int = Field(ge=0, le=65535)
    protocol: Literal["tcp", "udp", "icmp", "unknown"]
    service: str | None = Field(default=None, max_length=32)
    duration: float | None = Field(default=None, ge=0)
    orig_bytes: int | None = Field(default=None, ge=0)
    resp_bytes: int | None = Field(default=None, ge=0)
    conn_state: str | None = Field(default=None, max_length=16)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def check_ip(cls, value: str) -> str:
        return validate_ip_string(value)

    @field_validator("zeek_uid", "service", "conn_state")
    @classmethod
    def check_safe_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_text(value)


class NetworkDnsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_uid: str | None = Field(default=None, max_length=64)
    query_name: str = Field(min_length=1, max_length=255)
    query_type: str | None = Field(default=None, max_length=16)
    response_code: str | None = Field(default=None, max_length=32)
    answers: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("query_name")
    @classmethod
    def check_query_name(cls, value: str) -> str:
        sanitized = sanitize_hostname(value)
        if not sanitized:
            raise ValueError("Invalid DNS query_name.")
        return sanitized

    @field_validator("zeek_uid", "query_type", "response_code")
    @classmethod
    def check_meta(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_text(value)

    @field_validator("answers")
    @classmethod
    def check_answers(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in values[:32]:
            _validate_safe_text(item, allow_multi_label_host=True)
            if len(item) > 255:
                raise ValueError("DNS answer exceeds max length.")
            cleaned.append(item)
        return cleaned


class NetworkTlsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_uid: str = Field(min_length=1, max_length=64)
    server_name: str | None = Field(default=None, max_length=255)
    tls_version: str | None = Field(default=None, max_length=32)
    negotiated_protocol: str | None = Field(default=None, max_length=32)
    established: bool

    @field_validator("server_name")
    @classmethod
    def check_sni(cls, value: str | None) -> str | None:
        if value is None:
            return None
        sanitized = sanitize_hostname(value)
        if not sanitized:
            raise ValueError("Invalid TLS server_name.")
        return sanitized

    @field_validator("zeek_uid", "tls_version", "negotiated_protocol")
    @classmethod
    def check_tls_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_text(value)


class NetworkHttpPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_uid: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=255)
    http_method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"]
    response_status: int | None = Field(default=None, ge=100, le=599)

    @field_validator("hostname")
    @classmethod
    def check_hostname(cls, value: str) -> str:
        sanitized = sanitize_hostname(value)
        if not sanitized:
            raise ValueError("Invalid HTTP hostname.")
        return sanitized

    @field_validator("zeek_uid")
    @classmethod
    def check_uid(cls, value: str) -> str:
        return _validate_safe_text(value)


class NetworkProtocolAnomalyPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_uid: str | None = Field(default=None, max_length=64)
    anomaly_type: str = Field(min_length=1, max_length=64)
    protocol: str | None = Field(default=None, max_length=32)
    notice_code: str = Field(min_length=1, max_length=64)

    @field_validator("zeek_uid", "anomaly_type", "protocol", "notice_code")
    @classmethod
    def check_anomaly_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_safe_text(value)


class NetworkConnectionEvent(_BaseNetworkEvent):
    event_type: Literal["network.connection.observed"] = "network.connection.observed"
    payload: NetworkConnectionPayload


class NetworkDnsEvent(_BaseNetworkEvent):
    event_type: Literal["network.dns.observed"] = "network.dns.observed"
    payload: NetworkDnsPayload


class NetworkTlsEvent(_BaseNetworkEvent):
    event_type: Literal["network.tls.observed"] = "network.tls.observed"
    payload: NetworkTlsPayload


class NetworkHttpEvent(_BaseNetworkEvent):
    event_type: Literal["network.http.observed"] = "network.http.observed"
    payload: NetworkHttpPayload


class NetworkProtocolAnomalyEvent(_BaseNetworkEvent):
    event_type: Literal["network.protocol_anomaly.observed"] = "network.protocol_anomaly.observed"
    payload: NetworkProtocolAnomalyPayload


NetworkObservationEvent = Union[
    NetworkConnectionEvent,
    NetworkDnsEvent,
    NetworkTlsEvent,
    NetworkHttpEvent,
    NetworkProtocolAnomalyEvent,
]

