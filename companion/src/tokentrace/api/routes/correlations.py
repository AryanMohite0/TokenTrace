"""Authenticated Phase 4 correlation and bounded timeline API routes."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from tokentrace.api.authentication import require_authenticated_session
from tokentrace.domain.events.correlation import (
    CorrelationOutcome,
    EvidenceStatusLiteral,
    validate_canonical_uuid,
    validate_safe_token,
)
from tokentrace.infrastructure.zeek.schemas import CaptureScope

router = APIRouter(prefix="/api/v1", tags=["correlations"])

TimelineOutcomeFilterLiteral = Literal[
    "correlated",
    "ambiguous",
    "uncorrelated",
    "insufficient_evidence",
    "outside_capture_scope",
    "network_telemetry_unavailable",
    "not_evaluated",
]


class CorrelationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    time_window_seconds: int = Field(default=10, ge=1, le=300)
    browser_event_id: str | None = Field(default=None, min_length=36, max_length=36)
    limit: int = Field(default=100, ge=1, le=200)

    @field_validator("browser_event_id")
    @classmethod
    def check_uuid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        validated = validate_canonical_uuid(value)
        return str(validated)


@router.post("/correlations/run")
def run_correlations(
    request: Request,
    body: CorrelationRunRequest | None = None,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    params = body if body is not None else CorrelationRunRequest()
    return request.app.state.correlation_service.correlate_observations(
        time_window_seconds=params.time_window_seconds,
        browser_event_id=params.browser_event_id,
        limit=params.limit,
    )


@router.get("/correlations")
def list_correlations(
    request: Request,
    outcome: CorrelationOutcome | None = Query(default=None),
    capture_scope: CaptureScope | None = Query(default=None),
    zeek_run_id: Annotated[str, AfterValidator(validate_safe_token)] | None = Query(
        default=None, min_length=1, max_length=64
    ),
    evidence_status: EvidenceStatusLiteral | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.correlation_service.list_correlations(
        outcome=outcome.value if outcome is not None else None,
        capture_scope=capture_scope.value if capture_scope is not None else None,
        zeek_run_id=zeek_run_id,
        evidence_status=evidence_status,
        limit=limit,
        offset=offset,
    )


@router.get("/timeline")
def get_timeline(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    outcome: TimelineOutcomeFilterLiteral | None = Query(default=None),
    source_origin: str | None = Query(default=None, max_length=512),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    cursor_occurred_at: datetime | None = Query(default=None),
    cursor_event_id: Annotated[
        str,
        AfterValidator(lambda v: str(validate_canonical_uuid(v))),
    ] | None = Query(default=None, min_length=36, max_length=36),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    timeline = request.app.state.correlation_service.build_timeline(
        limit=limit,
        offset=offset,
        outcome=outcome,
        source_origin=source_origin,
        since=since,
        until=until,
        cursor_occurred_at=cursor_occurred_at,
        cursor_event_id=cursor_event_id,
    )
    timeline["lab_investigation"] = request.app.state.replay_lab_service.get_status()
    return timeline


class LabSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lab_session_id: str | None = Field(default=None, min_length=36, max_length=36)

    @field_validator("lab_session_id")
    @classmethod
    def check_session_uuid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(validate_canonical_uuid(value))


class LabDockerReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lab_session_id: str | None = Field(default=None, min_length=36, max_length=36)
    scenario: Literal["http_get_post_dns", "http_get", "http_post"] = "http_get_post_dns"
    duration_seconds: int = Field(default=30, ge=10, le=120)

    @field_validator("lab_session_id")
    @classmethod
    def check_replay_uuid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(validate_canonical_uuid(value))


@router.get("/lab/status")
def get_lab_status(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.replay_lab_service.get_status()


@router.post("/lab/session")
def start_lab_session(
    request: Request,
    body: LabSessionRequest | None = None,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    params = body if body is not None else LabSessionRequest()
    return request.app.state.replay_lab_service.start_session(lab_session_id=params.lab_session_id)


@router.post("/lab/replay-docker")
def run_lab_docker_replay(
    request: Request,
    body: LabDockerReplayRequest | None = None,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    params = body if body is not None else LabDockerReplayRequest()
    return request.app.state.replay_lab_service.run_docker_replay(
        lab_session_id=params.lab_session_id,
        scenario=params.scenario,
        duration_seconds=params.duration_seconds,
    )


@router.post("/lab/cleanup")
def cleanup_lab(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.replay_lab_service.cleanup()
