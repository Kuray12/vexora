"""Connector settings shared by every device that can send syslog."""

from __future__ import annotations

import ipaddress

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_sources(v: str | None) -> list[Network]:
    """Device addresses allowed to send (comma/space separated IPs or CIDRs).

    Narrow on purpose: syslog has no authentication (except TLS client certificates), so
    the sender address is what assigns a message to a connector.
    """
    out: list[Network] = []
    for part in (v or "").replace(",", " ").split():
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise ValueError(f"'{part}' is not an IP address or network") from exc
        if net.prefixlen < (16 if net.version == 4 else 48):
            raise ValueError(f"'{part}' is too broad: list the devices (at most a /16)")
        out.append(net)
    if len(out) > 32:
        raise ValueError("at most 32 sender addresses")
    return out


def normalize_sources(v: str | None) -> str | None:
    return ", ".join(str(n) for n in parse_sources(v)) or None
