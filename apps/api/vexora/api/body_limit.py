"""App-level request body cap (pure ASGI), so the API does not depend on whichever proxy is
deployed in front of it (compose gateway, ingress-nginx, or none) for its pre-auth limits.

Default: ``VEXORA_MAX_REQUEST_BODY_BYTES`` (2 MiB). Upload routes get the same larger caps as
the compose gateway / Helm upload ingress; each handler still enforces its own exact limit.

A declared Content-Length over the cap is refused with 413 before the app runs. A body sent
without one (chunked) is counted while it is read and stops at the cap: the reading endpoint
gets ``BodyTooLarge`` (an HTTPException, so FastAPI turns it into a 413, not a 400).
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from fastapi import HTTPException

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

MIB = 1024 * 1024
# (path pattern, cap): keep in step with infrastructure/docker/gateway/nginx.conf and the
# Helm ``ingress.uploads`` values.
UPLOAD_LIMITS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"^/api/v1/incidents/[^/]+/evidence$"), 55 * MIB),  # handler: 50 MB file
    (re.compile(r"^/api/v1/knowledge$"), 16 * MIB),  # handler: 15 MB document
    (re.compile(r"^/api/v1/system/updates/bundle$"), 8 * 1024 * MIB + MIB),  # handler: 8 GB
)


class BodyTooLarge(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Request body too large.")


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, default: int = 2 * MIB) -> None:
        self.app = app
        self.default = default

    def limit_for(self, path: str) -> int:
        for pattern, cap in UPLOAD_LIMITS:
            if pattern.match(path):
                return cap
        return self.default

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(scope.get("path", ""))
        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                v = value.decode("latin-1").strip()
                if v.isdigit() and int(v) > limit:
                    await _reject(send)
                    return
        received = 0

        async def limited() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLarge()
            return message

        await self.app(scope, limited, send)


async def _reject(send: Send) -> None:
    body = json.dumps(
        {"error": {"code": "payload_too_large", "message": "Request body too large."}}
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
