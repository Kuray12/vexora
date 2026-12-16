"""A host name that does not resolve is reported as a DNS failure, not as a VEXORA block."""

from __future__ import annotations

from typing import Any

import pytest

from vexora.core.security import netguard
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.common import HttpAdapterBase


async def test_unresolvable_host_is_a_dns_error(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> Any:
        raise netguard.ResolveFailed(f"cannot resolve {host}")

    monkeypatch.setattr(netguard, "_resolve", resolve)
    a = HttpAdapterBase(url="https://wazuh-indexer.example.invalid:9200")
    try:
        with pytest.raises(ConnectorError) as err:
            await a.request("GET", "/")
    finally:
        await a.aclose()
    msg = str(err.value)
    assert "cannot resolve wazuh-indexer.example.invalid" in msg
    assert "refused by VEXORA" not in msg and "DNS" in msg


async def test_metadata_is_still_refused(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    a = HttpAdapterBase(url="https://169.254.169.254/")
    try:
        with pytest.raises(ConnectorError, match="refused by VEXORA"):
            await a.request("GET", "/")
    finally:
        await a.aclose()
