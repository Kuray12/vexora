"""Plain http:// for on-prem TI sources (MISP, OpenCTI): local network only, stated honestly."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.common import HttpAdapterBase
from vexora.integrations.connectors.vendors import WazuhConfig
from vexora.threat_intelligence.threat_intel import adapters as ad
from vexora.threat_intelligence.threat_intel.sources import MISPConfig, OpenCTIConfig


def test_http_accepted_only_where_allowed() -> None:
    assert OpenCTIConfig(url="http://192.168.1.10:8080/").url == "http://192.168.1.10:8080"
    assert MISPConfig(url="http://misp.lan").plain_http is True
    assert OpenCTIConfig(url="https://opencti.example").plain_http is False
    with pytest.raises(ValidationError, match="https://"):
        WazuhConfig(url="http://wazuh.lan:9200")  # SIEM connectors stay HTTPS-only
    with pytest.raises(ValidationError, match="only apply to https"):
        OpenCTIConfig(url="http://10.0.0.5:8080", server_name="opencti")
    # A pin carried over from an earlier https URL is dropped, not silently "applied".
    c = OpenCTIConfig(url="http://10.0.0.5:8080", pinned_sha256="ab" * 32)
    assert c.pinned_sha256 is None and c.trusted_certificate is None


async def test_no_certificate_probe_for_http() -> None:
    cfg = OpenCTIConfig(url="http://10.255.255.1:8080")
    assert await integrations.trust_on_first_use(cfg) is cfg  # no network access


async def test_plain_http_refused_to_public_address_before_sending() -> None:
    a = HttpAdapterBase(url="http://8.8.8.8:8080", headers={"Authorization": "Bearer secret"})
    with pytest.raises(ConnectorError, match="only allowed to a local network address"):
        await a.request("GET", "/")
    await a.aclose()


async def test_plain_http_to_local_address_is_attempted() -> None:
    a = HttpAdapterBase(url="http://127.0.0.1:9", timeout=2)  # discard port: nothing listens
    with pytest.raises(ConnectorError) as exc:
        await a.request("GET", "/")
    assert "local network" not in str(exc.value)  # passed the guard, failed to connect
    await a.aclose()


async def test_http_connection_test_reports_unencrypted_transport() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        assert req.url.scheme == "http"
        q = req.read().decode()
        if "me {" in q or "me{" in q:
            return httpx.Response(200, json={"data": {"me": {"name": "connector"}}})
        return httpx.Response(200, json={"data": {"about": {"version": "6.0.0"}}})

    src = ad.OpenCTISource(
        url="http://10.0.0.5:8080", api_token="t" * 20, transport=httpx.MockTransport(h)
    )
    res = await src.test_connection()
    transport = next(c for c in res.checks if c.key == "tls")
    assert transport.label == "Transport" and "NOT encrypted" in transport.detail


async def test_declared_internal_network_allows_non_rfc1918_lan() -> None:
    # 172.32.0.0/16 is outside 172.16.0.0/12, so it is public unless declared internal.
    plain = HttpAdapterBase(url="http://172.32.20.18:8080")
    with pytest.raises(ConnectorError, match="Internal networks"):
        await plain.request("GET", "/")
    await plain.aclose()
    cfg = OpenCTIConfig(
        url="http://172.32.20.18:8080", internal_networks="172.32.0.0/16, 10.9.0.0/24"
    )
    assert cfg.internal_networks == "172.32.0.0/16, 10.9.0.0/24"
    a = HttpAdapterBase(url=cfg.url, internal_networks=cfg.internal_networks, timeout=0.5)
    await a._require_local_host()  # passes the guard without any network traffic
    other = HttpAdapterBase(url="http://8.8.8.8", internal_networks=cfg.internal_networks)
    with pytest.raises(ConnectorError, match=r"8.8.8.8"):
        await other.request("GET", "/")
    await a.aclose()
    await other.aclose()
    for bad in ("not-a-cidr", "0.0.0.0/0", "8.0.0.0/7"):
        with pytest.raises(ValidationError):
            OpenCTIConfig(url="http://172.32.20.18:8080", internal_networks=bad)


async def test_form_path_builds_misp_and_opencti_adapters_with_internal_networks() -> None:
    """Regression: the vendor factory (used by the form's Test connection) must accept the field."""
    from vexora.integrations.connectors import vendors as vd

    for product, creds in (("opencti", {"api_token": "t" * 20}), ("misp", {"api_key": "k" * 20})):
        spec = next(v for v in vd.of_kind("threat_intel") if v.product == product)
        cfg = spec.config_model.model_validate(
            {"url": "http://172.32.20.18:8080", "internal_networks": "172.32.0.0/16"}
        )
        a = integrations.build_draft_adapter(
            spec, cfg, spec.credentials_model.model_validate(creds)
        )
        assert a.plain_http and [str(n) for n in a.internal_networks] == ["172.32.0.0/16"]
        await a._require_local_host()  # allowed, no traffic
        await a.aclose()
        https = spec.config_model.model_validate(
            {"url": "https://10.0.0.5", "pinned_sha256": "ab" * 32}
        )
        b = integrations.build_draft_adapter(
            spec, https, spec.credentials_model.model_validate(creds)
        )
        assert not b.plain_http
        await b.aclose()
