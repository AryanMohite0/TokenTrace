"""Health and capabilities endpoints (safe metadata only)."""

from __future__ import annotations

from fastapi import APIRouter, Request

router = APIRouter(prefix="/api/v1", tags=["health"])


@router.get("/health")
def get_health(request: Request) -> dict[str, object]:
    return request.app.state.status_service.get_health()


@router.get("/capabilities")
def get_capabilities(request: Request) -> dict[str, object]:
    return request.app.state.status_service.get_capabilities()

