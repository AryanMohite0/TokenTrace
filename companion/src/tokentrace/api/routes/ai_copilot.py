"""Authenticated Phase 6 opt-in Gemini Investigation Copilot API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from tokentrace.api.authentication import require_authenticated_session
from tokentrace.domain.events.ai_analysis import DIGEST_SHA256_RE
from tokentrace.domain.events.correlation import validate_canonical_uuid

router = APIRouter(prefix="/api/v1/ai", tags=["gemini-copilot"])


class AiPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    browser_event_id: str = Field(min_length=36, max_length=36)

    @field_validator("browser_event_id")
    @classmethod
    def check_event_uuid(cls, value: str) -> str:
        return str(validate_canonical_uuid(value))


class AiAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    browser_event_id: str = Field(min_length=36, max_length=36)
    consent_granted: bool = False
    preview_digest: str = Field(min_length=64, max_length=64)

    @field_validator("browser_event_id")
    @classmethod
    def check_event_uuid(cls, value: str) -> str:
        return str(validate_canonical_uuid(value))

    @field_validator("preview_digest")
    @classmethod
    def check_digest(cls, value: str) -> str:
        cleaned = (value or "").strip().lower()
        if not DIGEST_SHA256_RE.fullmatch(cleaned):
            raise ValueError("preview_digest must be a 64-character lowercase SHA-256 hex digest.")
        return cleaned


@router.get("/status")
def get_ai_status(
    request: Request,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.gemini_copilot_service.get_status()


@router.post("/preview")
def preview_ai_analysis(
    request: Request,
    body: AiPreviewRequest,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.gemini_copilot_service.build_sanitized_preview(body.browser_event_id)


@router.post("/analyze")
def run_ai_analysis(
    request: Request,
    body: AiAnalyzeRequest,
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.gemini_copilot_service.analyze_with_consent(
        browser_event_id=body.browser_event_id,
        consent_granted=body.consent_granted,
        preview_digest=body.preview_digest,
    )


@router.get("/analyses")
def list_ai_analyses(
    request: Request,
    browser_event_id: str | None = Query(default=None, min_length=36, max_length=36),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    _session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    return request.app.state.gemini_copilot_service.list_analyses(
        browser_event_id=browser_event_id,
        limit=limit,
        offset=offset,
    )

