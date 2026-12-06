"""Bounded streaming ASGI request body limit middleware (256 KiB cap)."""

from __future__ import annotations

from typing import Any

from tokentrace.api.middleware.host_validation import _send_json_error


class RequestBodyLimitMiddleware:
    """Enforces maximum body bytes both via Content-Length and incremental chunk counting."""

    def __init__(self, app: Any, *, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = int(max_body_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "GET").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        cl_headers = [
            value.decode("ascii", errors="ignore").strip()
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if cl_headers:
            if len(cl_headers) > 1:
                await _send_json_error(send, 400, "Duplicate Content-Length header.", "invalid_content_length")
                return
            try:
                declared_len = int(cl_headers[0])
            except ValueError:
                await _send_json_error(send, 400, "Invalid Content-Length header.", "invalid_content_length")
                return
            if declared_len < 0:
                await _send_json_error(send, 400, "Negative Content-Length header.", "invalid_content_length")
                return
            if declared_len > self.max_body_bytes:
                await _send_json_error(
                    send,
                    413,
                    f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                    "payload_too_large",
                )
                return

        chunks: list[bytes] = []
        total_bytes = 0
        disconnect_message: dict[str, Any] | None = None

        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                disconnect_message = message
                break
            if msg_type != "http.request":
                continue

            body_part = message.get("body", b"")
            total_bytes += len(body_part)
            if total_bytes > self.max_body_bytes:
                await _send_json_error(
                    send,
                    413,
                    f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                    "payload_too_large",
                )
                return
            if body_part:
                chunks.append(body_part)
            if not message.get("more_body", False):
                break

        full_body = b"".join(chunks)
        sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            if disconnect_message is not None:
                return disconnect_message
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)

