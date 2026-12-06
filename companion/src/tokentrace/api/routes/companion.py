"""Authenticated companion status and retention endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from tokentrace.api.authentication import require_authenticated_session

router = APIRouter(prefix="/api/v1", tags=["companion"])


@router.get("/companion/status")
def get_companion_status(
    request: Request,
    session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.status_service.get_authenticated_status(session_info)


@router.get("/retention")
def get_retention_status(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, int]:
    return request.app.state.retention_service.get_summary()

