"""Bearer authentication dependency for TokenTrace Companion API."""

from __future__ import annotations

from fastapi import Header, Request

from tokentrace.domain.errors import AuthenticationError


def require_authenticated_session(
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, object]:
    if not authorization or not isinstance(authorization, str):
        raise AuthenticationError("missing_token", "Authorization Bearer token is required.")

    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("invalid_auth_header", "Authorization header must use Bearer scheme.")

    token = parts[1].strip()
    pairing_service = request.app.state.pairing_service
    return pairing_service.authenticate_bearer(token)

