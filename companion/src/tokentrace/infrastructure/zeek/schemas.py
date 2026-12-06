"""Centralized Phase 3 Zeek limits, enums, capture scopes, and diagnostic models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

PINNED_ZEEK_IMAGE = "zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"
EXPECTED_ZEEK_VERSION = "9.0.2"
ALLOWED_CAPTURE_INTERFACES = ("eth0",)
REQUIRED_CAPABILITIES = ("NET_ADMIN", "NET_RAW")
TOKENTRACE_CONTAINER_PREFIX = "tokentrace-zeek-"
TOKENTRACE_CONTAINER_LABEL = "tokentrace.managed=true"
SUPPORTED_ZEEK_LOGS = ("conn.log", "dns.log", "ssl.log", "http.log", "weird.log")


class CaptureScope(str, Enum):
    DOCKER_VISIBLE_TRAFFIC = "docker_visible_traffic"
    CONTAINER_ORIGINATED_TRAFFIC = "container_originated_traffic"
    WINDOWS_HOST_OUTSIDE_CAPTURE_SCOPE = "windows_host_outside_capture_scope"
    UNKNOWN_CAPTURE_SCOPE = "unknown_capture_scope"


class NetworkCorrelationStatus(str, Enum):
    TRAFFIC_OUTSIDE_DOCKER_CAPTURE_SCOPE = "traffic_outside_docker_capture_scope"
    UNCORRELATED = "uncorrelated"


class RunStatus(str, Enum):
    QUEUED = "QUEUED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    FAILED = "FAILED"
    DEGRADED = "DEGRADED"


class SensorState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    DEGRADED = "degraded"
    STOPPED_WITH_OBSERVATIONS = "stopped_with_observations"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ZeekResourceLimits:
    max_concurrent_containers: int = 1
    max_log_line_bytes: int = 1024 * 1024  # 1 MiB
    max_observations_per_run: int = 250_000
    max_run_log_bytes: int = 512 * 1024 * 1024  # 512 MiB
    default_test_duration_seconds: int = 180
    network_retention_days: int = 7
    run_metadata_retention_days: int = 30


DEFAULT_ZEEK_LIMITS = ZeekResourceLimits()


@dataclass(frozen=True, slots=True)
class ZeekAvailabilityResult:
    docker_ready: bool
    zeek_ready: bool
    docker_version: str | None = None
    zeek_version: str | None = None
    image_id: str | None = None
    image_ref: str = PINNED_ZEEK_IMAGE
    error_code: str | None = None
    error_detail: str | None = None

