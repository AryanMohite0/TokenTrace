"""Authenticated network-sensor control and observation query routes (Phase 3)."""

from __future__ import annotations

import json
from datetime import timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from tokentrace.api.authentication import require_authenticated_session
from tokentrace.api.dependencies import get_db_session
from tokentrace.domain.errors import CompanionError
from tokentrace.domain.events.network_observation import sanitize_hostname
from tokentrace.infrastructure.persistence.repositories import (
    NetworkObservationRepository,
    ZeekRunRepository,
)

router = APIRouter(prefix="/api/v1", tags=["network-sensor"])


class SensorStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interface: Literal["eth0"] = "eth0"
    capture_mode: Literal["docker_eth0", "controlled_test"] = "docker_eth0"
    duration_seconds: int | None = Field(default=180, ge=1, le=86400)


class SensorStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str | None = Field(default=None, min_length=1, max_length=64)


@router.get("/network-sensor/status")
def get_network_sensor_status(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.zeek_runner.get_sensor_status()


@router.post("/network-sensor/start")
def start_network_sensor(
    body: SensorStartRequest,
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.zeek_runner.start_run(
        interface=body.interface,
        capture_mode=body.capture_mode,
        duration_seconds=body.duration_seconds,
    )


@router.post("/network-sensor/stop")
def stop_network_sensor(
    request: Request,
    body: SensorStopRequest | None = None,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    run_id = body.run_id if body else None
    return request.app.state.zeek_runner.stop_run(run_id=run_id)


@router.get("/network-sensor/runs")
def list_network_sensor_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db_session),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    total = ZeekRunRepository.count(db)
    runs = ZeekRunRepository.list_runs(db, limit=limit, offset=offset)
    items = [
        {
            "run_id": r.run_id,
            "status": r.status,
            "zeek_version": r.zeek_version,
            "capture_interface": r.capture_interface,
            "capture_mode": r.capture_mode,
            "capture_scope": r.capture_scope,
            "started_at": r.started_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if r.started_at else None,
            "stopped_at": r.stopped_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if r.stopped_at else None,
            "packet_count": r.packet_count,
            "drop_count": r.drop_count,
            "observations_count": r.observations_count,
            "skipped_count": r.skipped_count,
            "error_code": r.error_code,
        }
        for r in runs
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/network-sensor/runs/{run_id}")
def get_network_sensor_run(
    run_id: str,
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.zeek_runner.refresh_run(run_id)


@router.get("/network-observations")
def list_network_observations(
    run_id: str | None = Query(default=None, max_length=64),
    event_type: str | None = Query(default=None, max_length=64),
    hostname: str | None = Query(default=None, max_length=255),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db_session),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    cleaned_host: str | None = None
    if hostname is not None:
        cleaned_host = sanitize_hostname(hostname)
        if not cleaned_host:
            raise CompanionError("invalid_filter", "Invalid hostname filter.", 422)

    total = NetworkObservationRepository.count(db, run_id=run_id)
    rows = NetworkObservationRepository.list_recent(
        db,
        run_id=run_id,
        event_type=event_type,
        hostname=cleaned_host,
        limit=limit,
        offset=offset,
    )
    items = [
        {
            "event_id": r.event_id,
            "run_id": r.run_id,
            "schema_version": r.schema_version,
            "event_type": r.event_type,
            "zeek_uid": r.zeek_uid,
            "occurred_at": r.occurred_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "ingested_at": r.ingested_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_ip": r.source_ip,
            "source_port": r.source_port,
            "destination_ip": r.destination_ip,
            "destination_port": r.destination_port,
            "hostname": r.hostname,
            "protocol": r.protocol,
            "service": r.service,
            "capture_scope": r.capture_scope,
            "payload": json.loads(r.sanitized_payload),
        }
        for r in rows
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}

