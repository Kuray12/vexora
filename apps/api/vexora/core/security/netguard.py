"""Outbound URL safety for user-supplied destinations (webhooks, model endpoints, connectors).

Two levels:
* ``is_metadata`` / ``check_not_metadata``: never talk to link-local or cloud metadata
  addresses (169.254.0.0/16, fe80::/10, the AWS/GCP/Azure/Alibaba metadata endpoints). Used for
  administrator-configured services that may legitimately live on private networks.
* ``check_public_https``: a destination for data leaving VEXORA (per-user webhooks) must be
  https and resolve only to public addresses, so it cannot be aimed at internal services.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import httpx

METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata", "metadata.azure.com", "instance-data"}
)
METADATA_IPS = frozenset(
    ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
)


class UnsafeDestination(ValueError):
    """The URL points at an address VEXORA must not contact. Message is operator-readable."""


class ResolveFailed(UnsafeDestination):
    """The host name does not resolve from the VEXORA server (a DNS problem, not a block).

    Still an UnsafeDestination, so callers that only know that class keep failing closed."""


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """Parse the legacy IPv4 spellings getaddrinfo/inet_aton accept but ``ipaddress`` does not:
    1-4 dot-separated parts, each decimal, hex (0x..) or octal (leading 0), the last part
    filling the remaining bytes (``2852039166``, ``0xa9fea9fe``, ``169.254.43518``)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for p in parts:
        try:
            if p[:2].lower() == "0x":
                n = int(p[2:], 16) if p[2:] else 0
            elif len(p) > 1 and p.startswith("0"):
                n = int(p, 8)
            else:
                if not p.isdigit():
                    return None
                n = int(p)
        except ValueError:
            return None
        nums.append(n)
    *head, last = nums
    if any(n > 0xFF for n in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    value = last
    for i, n in enumerate(head):
        value |= n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host = host.strip("[]").split("%")[0]
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _inet_aton(host) if host and host[0].isdigit() else None


def is_metadata(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_link_local or addr in METADATA_IPS


def literal_check_not_metadata(url: str) -> None:
    """Synchronous check of the URL text (no DNS): for input validation."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if host in METADATA_HOSTS:
        raise UnsafeDestination(f"{host} is a cloud metadata endpoint and cannot be used")
    ip = _ip(host)
    if ip is not None and is_metadata(ip):
        raise UnsafeDestination(f"{ip} is a link-local / metadata address and cannot be used")


async def _resolve(host: str, port: int) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    ip = _ip(host)
    if ip is not None:
        return {ip}
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ResolveFailed(f"cannot resolve {host}") from exc
    return {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}


async def check_not_metadata(url: str) -> None:
    literal_check_not_metadata(url)
    parts = urlsplit(url)
    host = parts.hostname or ""
    addrs = await _resolve(host, parts.port or (443 if parts.scheme == "https" else 80))
    bad = sorted(str(a) for a in addrs if is_metadata(a))
    if bad:
        raise UnsafeDestination(f"{host} resolves to a link-local / metadata address ({bad[0]})")


def literal_check_public_https(url: str) -> None:
    """Synchronous validation of the URL text: https, not an IP literal or name that is internal."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host:
        raise UnsafeDestination("the URL must start with https://")
    if parts.username or parts.password:
        raise UnsafeDestination("credentials in the URL are not allowed")
    ip = _ip(host)
    if ip is not None and not ip.is_global:
        raise UnsafeDestination("the URL must point to a public internet address")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan")):
        raise UnsafeDestination("the URL must point to a public internet address")
    literal_check_not_metadata(url)


async def check_public_https(url: str) -> None:
    """Full check right before sending: every resolved address must be public."""
    literal_check_public_https(url)
    parts = urlsplit(url)
    addrs = await _resolve(parts.hostname or "", parts.port or 443)
    if not addrs or any(not a.is_global or is_metadata(a) for a in addrs):
        raise UnsafeDestination(f"{parts.hostname} resolves to a non-public address")


# --- Pinned outbound transport ------------------------------------------------------------
# ``check_*`` above resolve the name once; a plain httpx client would then resolve it AGAIN
# when it connects, so a short-TTL DNS answer could swap in an internal address between the
# two lookups (rebinding). ``PinnedTransport`` closes that window: every request (including
# each redirect hop the client follows) is resolved and vetted inside the transport, and the
# connection goes to the vetted address. The URL carries the IP; the Host header and the TLS
# server name (SNI + certificate verification) stay on the hostname, so TLS checks are
# unchanged. Same approach as threat_intelligence/brand/probe.py.

Addr = ipaddress.IPv4Address | ipaddress.IPv6Address
Vetter = Callable[[str, int], Awaitable[list[Addr]]]


async def vet_not_metadata(host: str, port: int) -> list[Addr]:
    """Resolved addresses of host, refused when any is link-local / metadata."""
    if host.lower().rstrip(".") in METADATA_HOSTS:
        raise UnsafeDestination(f"{host} is a cloud metadata endpoint and cannot be used")
    addrs = sorted(await _resolve(host, port), key=str)
    bad = [str(a) for a in addrs if is_metadata(a)]
    if not addrs or bad:
        raise UnsafeDestination(f"{host} resolves to a link-local / metadata address")
    return addrs


async def vet_public(host: str, port: int) -> list[Addr]:
    """Resolved addresses of host, refused unless every one is a public address."""
    addrs = sorted(await _resolve(host, port), key=str)
    if not addrs or any(not a.is_global or is_metadata(a) for a in addrs):
        raise UnsafeDestination(f"{host} resolves to a non-public address")
    return addrs


async def vet_probe(host: str, port: int) -> list[Addr]:
    """For raw inspection connects: no metadata, link-local, loopback or unspecified address."""
    addrs = await vet_not_metadata(host, port)
    if any(a.is_loopback or a.is_unspecified or a.is_multicast for a in addrs):
        raise UnsafeDestination(f"{host} resolves to a loopback / reserved address")
    return addrs


class PinnedTransport(httpx.AsyncBaseTransport):
    """Wrap an httpx transport so every connection goes to an address ``vet`` approved."""

    def __init__(
        self, inner: httpx.AsyncBaseTransport | None = None, *, vet: Vetter = vet_not_metadata
    ) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._vet = vet

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        host = url.host
        port = url.port or (443 if url.scheme == "https" else 80)
        addrs = await self._vet(host, port)
        ip = str(addrs[0])
        if ip != host:
            if url.scheme == "https" and _ip(host) is None:
                request.extensions = {"sni_hostname": host, **request.extensions}
            request.headers.setdefault("Host", url.netloc.decode("ascii"))
            request.url = url.copy_with(host=ip)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def pinned_transport(*, public: bool = False, **kw: Any) -> PinnedTransport:
    """An ``httpx.AsyncHTTPTransport(**kw)`` (TLS verification on by default) pinned to the
    vetted address: ``public=True`` for data leaving VEXORA (webhooks), else not-metadata."""
    return PinnedTransport(
        httpx.AsyncHTTPTransport(**kw), vet=vet_public if public else vet_not_metadata
    )
