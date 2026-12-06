"""Configuration and strict loopback/extension validation for TokenTrace Companion."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

CHROME_EXTENSION_ID_RE = re.compile(r"^[a-p]{32}$")
LOOPBACK_BIND_HOST = "127.0.0.1"


def default_data_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "TokenTrace"
    return Path.home() / "AppData" / "Local" / "TokenTrace"


def validate_loopback_host(host: str) -> str:
    value = (host or "").strip()
    if value != LOOPBACK_BIND_HOST:
        raise ValueError(
            f"Refusing non-loopback bind host {value!r}; TokenTrace companion binds strictly to {LOOPBACK_BIND_HOST}."
        )
    return value


def validate_port(port: int) -> int:
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Invalid TCP port: {port!r}")
    return port


def validate_extension_id(extension_id: str | None) -> str:
    value = (extension_id or "").strip().lower()
    if not CHROME_EXTENSION_ID_RE.fullmatch(value):
        raise ValueError(
            "TOKENTRACE_EXTENSION_ID must be a valid 32-character Chrome extension ID (letters a-p)."
        )
    return value


@dataclass(frozen=True, slots=True)
class CompanionSettings:
    host: str = LOOPBACK_BIND_HOST
    port: int = 8765
    extension_id: str = ""
    data_dir: Path = field(default_factory=default_data_dir)
    pairing_ttl_seconds: int = 180
    pairing_max_attempts: int = 5
    session_ttl_seconds: int = 8 * 60 * 60
    retention_days: int = 30
    max_batch_events: int = 100
    max_event_bytes: int = 16 * 1024
    max_batch_bytes: int = 256 * 1024
    enable_docs: bool = False
    gemini_enabled: bool = False
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_timeout_seconds: float = 15.0
    gemini_max_retries: int = 1
    gemini_max_output_chars: int = 2000
    gemini_rpm_limit: int = 10

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", validate_loopback_host(self.host))
        object.__setattr__(self, "port", validate_port(int(self.port)))
        object.__setattr__(self, "extension_id", validate_extension_id(self.extension_id))
        object.__setattr__(self, "data_dir", Path(self.data_dir))
        model_name = (self.gemini_model or "").strip()
        if not model_name or len(model_name) > 64 or not re.fullmatch(r"^[A-Za-z0-9._:/-]+$", model_name):
            raise ValueError("Invalid gemini_model identifier.")
        object.__setattr__(self, "gemini_model", model_name)
        if self.pairing_ttl_seconds < 10:
            raise ValueError("pairing_ttl_seconds must be >= 10")
        if self.pairing_max_attempts < 1:
            raise ValueError("pairing_max_attempts must be >= 1")
        if self.session_ttl_seconds < 60:
            raise ValueError("session_ttl_seconds must be >= 60")
        if self.retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        if not (1.0 <= float(self.gemini_timeout_seconds) <= 60.0):
            raise ValueError("gemini_timeout_seconds must be between 1 and 60")
        if not (0 <= int(self.gemini_max_retries) <= 3):
            raise ValueError("gemini_max_retries must be between 0 and 3")
        if not (256 <= int(self.gemini_max_output_chars) <= 8000):
            raise ValueError("gemini_max_output_chars must be between 256 and 8000")
        if not (1 <= int(self.gemini_rpm_limit) <= 120):
            raise ValueError("gemini_rpm_limit must be between 1 and 120")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "data" / "tokentrace.db"

    @property
    def expected_host_header(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def allowed_extension_origin(self) -> str:
        return f"chrome-extension://{self.extension_id}"

    @classmethod
    def from_env(
        cls,
        *,
        host: str | None = None,
        port: int | None = None,
        extension_id: str | None = None,
        data_dir: Path | str | None = None,
        retention_days: int | None = None,
        enable_docs: bool | None = None,
        gemini_enabled: bool | None = None,
        gemini_model: str | None = None,
        gemini_timeout_seconds: float | None = None,
        gemini_max_retries: int | None = None,
        gemini_max_output_chars: int | None = None,
        gemini_rpm_limit: int | None = None,
    ) -> "CompanionSettings":
        resolved_host = host if host is not None else os.environ.get("TOKENTRACE_HOST", LOOPBACK_BIND_HOST)
        resolved_port = port if port is not None else int(os.environ.get("TOKENTRACE_PORT", "8765"))
        resolved_ext_id = extension_id if extension_id is not None else os.environ.get("TOKENTRACE_EXTENSION_ID", "")
        resolved_data_dir = (
            Path(data_dir)
            if data_dir is not None
            else Path(os.environ.get("TOKENTRACE_DATA_DIR", str(default_data_dir())))
        )
        resolved_retention = (
            retention_days
            if retention_days is not None
            else int(os.environ.get("TOKENTRACE_RETENTION_DAYS", "30"))
        )
        resolved_docs = (
            enable_docs
            if enable_docs is not None
            else os.environ.get("TOKENTRACE_ENABLE_DOCS", "").strip().lower() in {"1", "true", "yes"}
        )
        resolved_gemini_enabled = (
            gemini_enabled
            if gemini_enabled is not None
            else os.environ.get("TOKENTRACE_GEMINI_ENABLED", "").strip().lower() in {"1", "true", "yes"}
        )
        resolved_gemini_model = (
            gemini_model
            if gemini_model is not None
            else os.environ.get("TOKENTRACE_GEMINI_MODEL", "gemini-3.5-flash-lite")
        )
        resolved_gemini_timeout = (
            gemini_timeout_seconds
            if gemini_timeout_seconds is not None
            else float(os.environ.get("TOKENTRACE_GEMINI_TIMEOUT_SECONDS", "15.0"))
        )
        resolved_gemini_retries = (
            gemini_max_retries
            if gemini_max_retries is not None
            else int(os.environ.get("TOKENTRACE_GEMINI_MAX_RETRIES", "1"))
        )
        resolved_gemini_output = (
            gemini_max_output_chars
            if gemini_max_output_chars is not None
            else int(os.environ.get("TOKENTRACE_GEMINI_MAX_OUTPUT_CHARS", "2000"))
        )
        resolved_gemini_rpm = (
            gemini_rpm_limit
            if gemini_rpm_limit is not None
            else int(os.environ.get("TOKENTRACE_GEMINI_RPM_LIMIT", "10"))
        )
        return cls(
            host=resolved_host,
            port=resolved_port,
            extension_id=resolved_ext_id,
            data_dir=resolved_data_dir,
            retention_days=resolved_retention,
            enable_docs=resolved_docs,
            gemini_enabled=resolved_gemini_enabled,
            gemini_model=resolved_gemini_model,
            gemini_timeout_seconds=resolved_gemini_timeout,
            gemini_max_retries=resolved_gemini_retries,
            gemini_max_output_chars=resolved_gemini_output,
            gemini_rpm_limit=resolved_gemini_rpm,
        )

