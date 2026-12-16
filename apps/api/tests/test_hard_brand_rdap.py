"""H46: RDAP lookups connect only to the address that was vetted as public."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx
import pytest

from vexora.core.security import netguard
from vexora.threat_intelligence.brand import probe


async def test_rdap_refuses_a_registry_that_resolves_internally(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> list[Any]:
        return [ipaddress.ip_address("10.0.0.5")]

    monkeypatch.setattr(netguard, "_resolve", resolve)
    with pytest.raises(probe.ProbeError, match="non-public"):
        await probe.rdap("example.com")


async def test_pinned_transport_connects_to_the_vetted_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> list[Any]:
        return [ipaddress.ip_address("93.184.216.34")]

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    monkeypatch.setattr(netguard, "_resolve", resolve)
    t = netguard.PinnedTransport(httpx.MockTransport(handler), vet=netguard.vet_public)
    async with httpx.AsyncClient(transport=t) as c:
        await c.get("https://rdap.example.net/domain/x")
    assert seen[0].url.host == "93.184.216.34"
    assert seen[0].headers["host"] == "rdap.example.net"
    assert seen[0].extensions.get("sni_hostname") == "rdap.example.net"
