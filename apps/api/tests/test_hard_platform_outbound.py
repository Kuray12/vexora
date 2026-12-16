"""Hardening: outbound destinations are pinned to the vetted address (H34/H38/H47), the TLS
certificate probe is guarded (H35) and the SMTP host is checked (H37).

No test opens a real network connection: DNS is replaced and inner transports are mocks.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from vexora.ai_intelligence.copilot import tasks
from vexora.core.security import crypto, netguard
from vexora.integrations.connectors import tls
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.common import HttpAdapterBase
from vexora.integrations.notify import service as notify

PUBLIC = ipaddress.ip_address("93.184.216.34")
PRIVATE = ipaddress.ip_address("10.20.30.40")
METADATA = ipaddress.ip_address("169.254.169.254")


def _dns(monkeypatch: pytest.MonkeyPatch, *answers: Any) -> list[str]:
    """Replace netguard's resolver: each lookup returns the next answer (the last repeats)."""
    asked: list[str] = []
    seq: Iterator[Any] = iter(answers)
    last: list[Any] = [answers[-1]]

    async def resolve(host: str, port: int) -> set[Any]:
        ip = netguard._ip(host)
        if ip is not None:
            return {ip}
        asked.append(host)
        try:
            last[0] = next(seq)
        except StopIteration:
            pass
        return {last[0]}

    monkeypatch.setattr(netguard, "_resolve", resolve)
    return asked


# --------------------------------------------------------------------------- transport


async def test_pinned_transport_connects_to_the_vetted_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PUBLIC)
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(204)

    t = netguard.PinnedTransport(httpx.MockTransport(handler), vet=netguard.vet_public)
    async with httpx.AsyncClient(transport=t) as c:
        r = await c.post("https://hooks.example.com:8443/in?x=1", json={"a": 1})
    assert r.status_code == 204
    req = seen[0]
    assert req.url.host == str(PUBLIC) and req.url.port == 8443
    assert req.url.path == "/in" and req.url.query == b"x=1"
    assert req.headers["host"] == "hooks.example.com:8443"  # Host stays on the name
    assert req.extensions["sni_hostname"] == "hooks.example.com"  # TLS name too


async def test_pinned_transport_refuses_a_rebound_answer(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # first lookup (the pre-check) is public, the connect-time lookup is the metadata service
    _dns(monkeypatch, PUBLIC, METADATA)
    await netguard.check_public_https("https://rebind.example.com/x")
    t = netguard.PinnedTransport(
        httpx.MockTransport(lambda r: httpx.Response(200)), vet=netguard.vet_public
    )
    async with httpx.AsyncClient(transport=t) as c:
        with pytest.raises(netguard.UnsafeDestination):
            await c.get("https://rebind.example.com/x")


async def test_not_metadata_vetter_allows_private_but_not_metadata(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PRIVATE)
    assert await netguard.vet_not_metadata("siem.corp.example", 443) == [PRIVATE]
    _dns(monkeypatch, METADATA)
    with pytest.raises(netguard.UnsafeDestination):
        await netguard.vet_not_metadata("siem.corp.example", 443)
    with pytest.raises(netguard.UnsafeDestination):
        await netguard.vet_not_metadata("metadata.google.internal", 80)
    with pytest.raises(netguard.UnsafeDestination):  # numeric spelling of 169.254.169.254
        await netguard.vet_not_metadata("2852039166", 80)


# --------------------------------------------------------------------------- connectors


async def test_connector_requests_go_to_the_vetted_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PRIVATE)
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True})

    a = HttpAdapterBase(url="https://siem.corp.example:9200", server_name="siem-internal")
    pinned = a._client._transport
    assert isinstance(pinned, netguard.PinnedTransport)
    pinned._inner = httpx.MockTransport(handler)
    try:
        r = await a.request("GET", "/_cluster/health")
    finally:
        await a.aclose()
    assert r.status_code == 200
    req = seen[0]
    assert req.url.host == str(PRIVATE) and req.url.port == 9200
    assert req.headers["host"] == "siem.corp.example:9200"
    assert req.extensions["sni_hostname"] == "siem-internal"  # configured override wins


async def test_connector_refuses_a_rebind_to_metadata_at_connect(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PRIVATE, METADATA)
    a = HttpAdapterBase(url="https://siem.corp.example:9200")
    a._client._transport._inner = httpx.MockTransport(lambda r: httpx.Response(200))  # type: ignore[attr-defined]
    try:
        with pytest.raises(ConnectorError, match="refused by VEXORA"):
            await a.request("GET", "/")
    finally:
        await a.aclose()


async def test_plain_http_connector_vetter_refuses_public_addresses(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    a = HttpAdapterBase(url="http://graylog.corp.example:9000", internal_networks="172.32.0.0/16")
    try:
        _dns(monkeypatch, PRIVATE)
        assert await a._vet("graylog.corp.example", 9000) == [PRIVATE]
        _dns(monkeypatch, ipaddress.ip_address("172.32.5.5"))  # declared internal
        assert await a._vet("graylog.corp.example", 9000)
        _dns(monkeypatch, PUBLIC)
        with pytest.raises(netguard.UnsafeDestination, match="local network"):
            await a._vet("graylog.corp.example", 9000)
    finally:
        await a.aclose()


# --------------------------------------------------------------------------- copilot task webhook


async def test_task_webhook_rebind_is_blocked(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PUBLIC, METADATA)
    url = "https://hooks.example.com/agent"
    out = await tasks._notify(
        {"webhook": {"url_enc": crypto.encrypt(url, purpose=tasks.PURPOSE)}},
        "TEST task",
        uuid.uuid4(),
        uuid.uuid4(),
        "completed",
        "answer",
        {},
    )
    assert out["webhook"].startswith("blocked")


async def test_task_webhook_is_sent_through_the_pinned_transport(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PUBLIC)
    seen: list[httpx.Request] = []
    real = netguard.pinned_transport

    def pinned(**kw: Any) -> netguard.PinnedTransport:
        t = real(**kw)
        assert kw.get("public") is True
        t._inner = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200))
        return t

    monkeypatch.setattr(netguard, "pinned_transport", pinned)
    out = await tasks._notify(
        {
            "webhook": {
                "url_enc": crypto.encrypt("https://hooks.example.com/a", purpose=tasks.PURPOSE)
            }
        },
        "TEST task",
        uuid.uuid4(),
        uuid.uuid4(),
        "completed",
        "answer",
        {},
    )
    assert out["webhook"] == "sent"
    assert seen[0].url.host == str(PUBLIC) and seen[0].headers["host"] == "hooks.example.com"


# --------------------------------------------------------------------------- TLS probe


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:22",
        "https://169.254.169.254",
        "https://[::1]:443",
        "https://0.0.0.0:8443",
    ],
)
async def test_tls_probe_endpoint_refuses_loopback_and_metadata(url: str, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def never(*a: Any, **kw: Any) -> None:
        raise AssertionError("must not connect")

    monkeypatch.setattr(tls.socket, "create_connection", never)
    with pytest.raises(tls.ProbeFailed, match="not allowed"):
        await tls.probe_untrusted_certificate(url)


async def test_trust_on_first_use_probe_refuses_metadata(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def never(*a: Any, **kw: Any) -> None:
        raise AssertionError("must not connect")

    monkeypatch.setattr(tls.socket, "create_connection", never)
    for url in ("https://169.254.169.254", "https://2852039166:443"):
        with pytest.raises(tls.ProbeFailed, match="not allowed"):
            await tls.probe_certificate(url)
    _dns(monkeypatch, METADATA)
    with pytest.raises(tls.ProbeFailed, match="not allowed"):
        await tls.probe_certificate("https://siem.corp.example:9200")


async def test_tls_probe_route_uses_the_strict_probe() -> None:
    import inspect

    from vexora.integrations.connectors import router

    assert "probe_untrusted_certificate" in inspect.getsource(router.tls_probe)


async def test_tls_probe_errors_are_generic(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[tuple[str, int]] = []

    def refused(addr: tuple[str, int], timeout: float = 0) -> None:
        calls.append(addr)
        raise ConnectionRefusedError("[Errno 111] Connection refused by 10.0.0.9:22")

    monkeypatch.setattr(tls.socket, "create_connection", refused)
    with pytest.raises(tls.ProbeFailed) as exc:
        await tls.probe_certificate("https://10.0.0.9:22")
    assert "refused" not in str(exc.value) and "Errno" not in str(exc.value)
    assert calls == [("10.0.0.9", 22)]


async def test_tls_probe_connects_to_the_vetted_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, PRIVATE)
    calls: list[tuple[str, int]] = []

    def capture(addr: tuple[str, int], timeout: float = 0) -> None:
        calls.append(addr)
        raise TimeoutError("timed out")

    monkeypatch.setattr(tls.socket, "create_connection", capture)
    with pytest.raises(tls.ProbeFailed):
        await tls.probe_certificate("https://siem.corp.example:9200")
    assert calls == [(str(PRIVATE), 9200)]


# --------------------------------------------------------------------------- SMTP


def _email(host: str) -> dict[str, Any]:
    return {
        "smtp_host": host,
        "smtp_port": 587,
        "from_address": "soc@test.vexora.invalid",
        "to": "a@test.vexora.invalid",
    }


@pytest.mark.parametrize("host", ["169.254.169.254", "2852039166", "metadata.google.internal"])
def test_smtp_host_cannot_be_metadata(host: str) -> None:
    with pytest.raises(notify.ChannelError):
        notify.validate_channel("email", _email(host), "pw", existing_secret=False)


async def test_smtp_host_resolving_to_metadata_is_refused_before_sending(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _dns(monkeypatch, METADATA)
    sent: list[Any] = []
    monkeypatch.setattr(notify, "_smtp_send", lambda *a: sent.append(a))
    cfg = notify.validate_channel("email", _email("smtp.example.com"), "pw", existing_secret=False)
    with pytest.raises(notify.ChannelError, match="metadata"):
        await notify._smtp_guard(cfg)
    _dns(monkeypatch, PRIVATE)
    await notify._smtp_guard(cfg)  # an internal relay is fine
    assert not sent
