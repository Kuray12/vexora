"""Feed credentials: username ``vexora`` and a generated password, in the Authorization header.

Firewalls support HTTP Basic (all of them) or a Bearer token (some). Credentials in the URL are
never accepted: they end up in proxy and access logs.
"""

from __future__ import annotations

import base64
import binascii

from fastapi import Request, Response

USERNAME = "vexora"
REALM = "VEXORA blocklist"


def presented_password(request: Request) -> str | None:
    """The password sent with the request, or ``None`` when absent or malformed."""
    scheme, _, value = (request.headers.get("authorization") or "").partition(" ")
    scheme, value = scheme.lower(), value.strip()
    if scheme == "bearer":
        return value or None
    if scheme != "basic":
        return None
    try:
        user, _, password = base64.b64decode(value, validate=True).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return password if user == USERNAME else None


def challenge() -> Response:
    """The single answer for every refused pull (no hint which part was wrong)."""
    return Response(
        "authentication required\n",
        status_code=401,
        media_type="text/plain",
        headers={"WWW-Authenticate": f'Basic realm="{REALM}"', "Cache-Control": "no-store"},
    )
