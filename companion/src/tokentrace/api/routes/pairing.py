"""One-time pairing and session revocation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from tokentrace.api.authentication import require_authenticated_session

router = APIRouter(prefix="/api/v1", tags=["pairing"])


class PairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pairing_code: str = Field(min_length=4, max_length=32)


@router.post("/pair")
def pair_extension(body: PairRequest, request: Request) -> dict[str, str]:
    origin = request.headers.get("origin", "")
    ext_id = origin.removeprefix("chrome-extension://")
    return request.app.state.pairing_service.pair(body.pairing_code, extension_id=ext_id)


@router.post("/pairing/revoke")
def revoke_pairing(
    request: Request,
    session_info: dict[str, object] = Depends(require_authenticated_session),
) -> dict[str, object]:
    session_id = str(session_info["session_id"])
    revoked = request.app.state.pairing_service.revoke_session(session_id)
    return {"revoked": revoked, "session_id": session_id}

