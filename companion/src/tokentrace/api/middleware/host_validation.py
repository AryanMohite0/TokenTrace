"""Strict Host header validation preventing DNS rebinding and non-loopback host spoofing."""

from __future__ import annotations

import json
from typing import Any


async def _send_json_error(send: Any, status: int, detail: str, error_code: str) -> None:
    body = json.dumps({"detail": detail, "errorCode": error_code}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class HostValidationMiddleware:
    """ASGI middleware enforcing an exact configured loopback Host:port header."""

    def __init__(self, app: Any, *, expected_host: str) -> None:
        self.app = app
        self.expected_host = expected_host.strip().lower()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        host_headers = [
            value.decode("latin-1").strip().lower()
            for name, value in scope.get("headers", [])
            if name.lower() == b"host"
        ]
        if len(host_headers) != 1 or host_headers[0] != self.expected_host:
            await _send_json_error(send, 403, "Forbidden Host header.", "invalid_host")
            return

        await self.app(scope, receive, send)

