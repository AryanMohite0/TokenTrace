"""Authenticated browser exposure batch ingestion and read endpoints."""

from __future__ import annotations

import json
from datetime import timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from tokentrace.api.authentication import require_authenticated_session
from tokentrace.api.dependencies import get_db_session
from tokentrace.domain.errors import CompanionError
from tokentrace.domain.events.browser_exposure import validate_exact_http_origin
from tokentrace.infrastructure.persistence.repositories import BrowserObservationRepository

router = APIRouter(prefix="/api/v1", tags=["browser-observations"])


@router.post("/browser-observations/batch")
async def ingest_browser_observations_batch(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> JSONResponse:
    raw_bytes = await request.body()
    try:
        raw_payload: Any = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise CompanionError("invalid_json", "Request body must be valid UTF-8 JSON.", 400) from exc

    status_code, result = request.app.state.ingestion_service.ingest_batch(raw_payload)
    return JSONResponse(status_code=status_code, content=result.model_dump(mode="json"))


@router.get("/browser-observations")
def list_browser_observations(
    source_origin: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db_session),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    canonical_filter: str | None = None
    if source_origin is not None:
        try:
            canonical_filter = validate_exact_http_origin(source_origin)
        except ValueError as exc:
            raise CompanionError("invalid_filter", "source_origin filter must be an exact HTTP/HTTPS origin.", 422) from exc

    total = BrowserObservationRepository.count(db)
    rows = BrowserObservationRepository.list_recent(
        db,
        source_origin=canonical_filter,
        limit=limit,
        offset=offset,
    )
    items = [
        {
            "event_id": r.event_id,
            "schema_version": r.schema_version,
            "event_type": r.event_type,
            "occurred_at": r.occurred_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "ingested_at": r.ingested_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_origin": r.source_origin,
            "destination_origin": r.destination_origin,
            "request_method": r.request_method,
            "candidate_source": r.candidate_source,
            "candidate_kind": r.candidate_kind,
            "candidate_label": r.candidate_label,
            "match_type": r.match_type,
        }
        for r in rows
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}

