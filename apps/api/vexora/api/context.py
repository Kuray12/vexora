"""Who is acting and from where — passed explicitly into services."""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field

from fastapi import Request

from vexora.config import get_settings


@dataclass(frozen=True)
class RequestContext:
    ip: str | None = None
    user_agent: str | None = None
    request_id: str | None = None


@dataclass(frozen=True)
class Actor:
    user_id: uuid.UUID | None
    label: str
    ctx: RequestContext = field(default_factory=RequestContext)
    permissions: frozenset[str] = frozenset()

    @classmethod
    def system(cls, label: str = "system") -> Actor:
        return cls(user_id=None, label=label)


def _is_trusted(ip: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def client_ip(request: Request) -> str | None:
    """Resolve the client IP, honouring X-Forwarded-For only from trusted proxies."""
    peer = request.client.host if request.client else None
    networks = [ipaddress.ip_network(c, strict=False) for c in get_settings().trusted_proxies]
    if peer is None or not networks or not _is_trusted(peer, networks):
        return _valid_ip(peer)
    xff = request.headers.get("x-forwarded-for", "")
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    # Walk from the right: the first hop that is not a trusted proxy is the client.
    for hop in reversed(hops):
        if not _is_trusted(hop, networks):
            return _valid_ip(hop)
    return _valid_ip(peer)


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def request_context(request: Request) -> RequestContext:
    ua = request.headers.get("user-agent")
    return RequestContext(
        ip=client_ip(request),
        user_agent=ua[:512] if ua else None,
        request_id=getattr(request.state, "request_id", None),
    )
