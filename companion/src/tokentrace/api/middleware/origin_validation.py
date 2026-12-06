"""Strict Chrome extension Origin and client-header validation middleware."""

from __future__ import annotations

from typing import Any

from tokentrace.api.middleware.host_validation import _send_json_error

EXTENSION_ONLY_PATHS = frozenset(
    {
        "/api/v1/pair",
        "/api/v1/pairing/revoke",
        "/api/v1/browser-observations",
        "/api/v1/browser-observations/batch",
        "/api/v1/companion/status",
        "/api/v1/retention",
        "/api/v1/network-sensor/status",
        "/api/v1/network-sensor/start",
        "/api/v1/network-sensor/stop",
        "/api/v1/network-sensor/runs",
        "/api/v1/network-observations",
        "/api/v1/correlations/run",
        "/api/v1/correlations",
        "/api/v1/timeline",
        "/api/v1/lab/status",
        "/api/v1/lab/session",
        "/api/v1/lab/replay-docker",
        "/api/v1/lab/cleanup",
        "/api/v1/ai/status",
        "/api/v1/ai/preview",
        "/api/v1/ai/analyze",
        "/api/v1/ai/analyses",
    }
)


def _is_extension_only_path(path: str) -> bool:
    return path in EXTENSION_ONLY_PATHS or path.startswith("/api/v1/network-sensor/runs/")


class OriginValidationMiddleware:
    """Rejects unapproved origins on all routes and requires exact extension origin on stateful endpoints."""

    def __init__(self, app: Any, *, allowed_origin: str) -> None:
        self.app = app
        self.allowed_origin = allowed_origin.strip()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "GET").upper()
        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers", [])
        origins = [
            value.decode("latin-1").strip()
            for name, value in headers
            if name.lower() == b"origin"
        ]
        if len(origins) > 1:
            await _send_json_error(send, 403, "Multiple Origin headers are forbidden.", "invalid_origin")
            return

        if origins and origins[0] != self.allowed_origin:
            await _send_json_error(send, 403, "Origin is not authorized.", "invalid_origin")
            return

        path = scope.get("path", "")
        if _is_extension_only_path(path):
            if not origins or origins[0] != self.allowed_origin:
                await _send_json_error(send, 403, "Configured extension Origin is required.", "invalid_origin")
                return
            client_headers = [
                value.decode("latin-1").strip()
                for name, value in headers
                if name.lower() == b"x-tokentrace-client"
            ]
            if len(client_headers) != 1 or not client_headers[0].startswith("tokentrace-extension/"):
                await _send_json_error(
                    send,
                    403,
                    "Missing or invalid X-TokenTrace-Client header.",
                    "invalid_client_header",
                )
                return

        await self.app(scope, receive, send)

