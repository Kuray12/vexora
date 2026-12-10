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
from urllib.parse import urlsplit

METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata", "metadata.azure.com", "instance-data"}
)
METADATA_IPS = frozenset(
    ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
)


class UnsafeDestination(ValueError):
    """The URL points at an address VEXORA must not contact. Message is operator-readable."""


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%")[0])
    except ValueError:
        return None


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
        raise UnsafeDestination(f"cannot resolve {host}") from exc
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
