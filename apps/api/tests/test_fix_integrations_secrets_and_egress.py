"""Regression tests for audit findings F05, F06, F14 and F15.

F05: stored connector / LLM secrets never follow an endpoint change.
F06: the AI call log returns model output only to the user the call was made for.
F14: the brand probe connects only to the address it vetted (A and AAAA), on every hop.
F15: numeric IPv4 spellings are caught, and LLM providers resolve-check before connecting.

No test opens a real network connection: resolvers and transports are replaced.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from tests.conftest import SYSTEM, login, make_user
from vexora.ai_intelligence.llm import providers
from vexora.ai_intelligence.llm import service as llm_service
from vexora.ai_intelligence.llm.models import AIInvocation, AIProvider
from vexora.api.errors import ValidationFailed
from vexora.core.security import crypto, netguard
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.brand import probe

PIN_A = "c7b4801dd3d0bfa2433eadd179e1b3d0e2b8755c4a994238d2656e366711ccd2"
PIN_B = "ab" * 32


# --------------------------------------------------------------------------- F05 connectors


async def test_connector_endpoint_change_requires_credentials(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as adm:
        await login(adm, await make_user("security_engineer"))
        name = f"TEST F05 Wazuh {uuid.uuid4().hex[:6]}"
        creds = {"username": "vexora", "password": "SuperSecret-F05-123"}
        r = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": name,
                "config": {"url": "https://indexer.f05.invalid:9200", "pinned_sha256": PIN_A},
                "credentials": creds,
            },
        )
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        url = f"/api/v1/integrations/connectors/{cid}"
        async with get_sessionmaker()() as db:
            before = (await db.get(Connector, uuid.UUID(cid))).credentials_encrypted  # type: ignore[union-attr]

        # The confirm_name lock still comes first.
        locked = await adm.patch(url, json={"config": {"url": "https://evil.f05.invalid"}})
        assert locked.json()["error"]["code"] == "confirm_name_required"

        for change in (
            {"url": "https://203.0.113.77:9200", "pinned_sha256": PIN_B},  # the audit repro
            {"url": "https://evil.f05.invalid:9200"},
            {"server_name": "evil.f05.invalid"},
            {"pinned_sha256": PIN_B},
        ):
            r = await adm.patch(url, json={"config": change, "confirm_name": name})
            assert r.status_code == 422, (change, r.text)
            assert r.json()["error"]["code"] == "credentials_required_on_endpoint_change"
            assert "SuperSecret" not in r.text

        async with get_sessionmaker()() as db:
            c = await db.get(Connector, uuid.UUID(cid))
            assert c is not None
            assert c.credentials_encrypted == before  # nothing changed
            assert c.config["url"] == "https://indexer.f05.invalid:9200"
            assert c.config["pinned_sha256"] == PIN_A

        # Non-endpoint settings (and resending the same endpoint) need no credentials.
        same = await adm.patch(
            url,
            json={
                "config": {"url": "https://indexer.f05.invalid:9200", "min_rule_level": 7},
                "confirm_name": name,
            },
        )
        assert same.status_code == 200, same.text
        assert same.json()["config"]["min_rule_level"] == 7

        # With the credentials re-entered, the endpoint can change.
        moved = await adm.patch(
            url,
            json={
                "config": {"url": "https://other.f05.invalid:9200", "pinned_sha256": PIN_B},
                "credentials": creds,
                "confirm_name": name,
            },
        )
        assert moved.status_code == 200, moved.text
        assert moved.json()["config"]["url"] == "https://other.f05.invalid:9200"
    async with get_sessionmaker()() as db:
        await db.delete(await db.get(Connector, uuid.UUID(cid)))
        await db.commit()


# --------------------------------------------------------------------------- F05 LLM


async def test_llm_base_url_change_requires_api_key() -> None:
    cfg = llm_service.ProviderConfig(
        name=f"TEST F05 LLM {uuid.uuid4().hex[:6]}",
        kind="openai_compatible",
        base_url="https://llm.f05.invalid/v1",
        model="m",
    )
    async with get_sessionmaker()() as db:
        p = await llm_service.create(db, SYSTEM, cfg, "sk-test-F05-secret-1")
        stored = p.api_key_encrypted
        with pytest.raises(ValidationFailed) as exc:
            await llm_service.update_provider(
                db, SYSTEM, p, {"base_url": "https://evil.f05.invalid/v1"}, None
            )
        assert exc.value.code == "credentials_required_on_endpoint_change"
        assert p.base_url == "https://llm.f05.invalid/v1" and p.api_key_encrypted == stored

        # Same URL (normalised) and other settings: no key needed.
        await llm_service.update_provider(
            db, SYSTEM, p, {"base_url": "https://llm.f05.invalid/v1/", "model": "m2"}, None
        )
        assert p.model == "m2" and p.api_key_encrypted == stored

        # Re-entering the key allows the move.
        await llm_service.update_provider(
            db,
            SYSTEM,
            p,
            {"base_url": "https://new.f05.invalid/v1"},
            llm_service.ApiKey(api_key="sk-test-F05-secret-2"),
        )
        assert p.base_url == "https://new.f05.invalid/v1"
        assert crypto.decrypt(p.api_key_encrypted, purpose=llm_service.KEY_PURPOSE).endswith("-2")
        await db.delete(await db.get(AIProvider, p.id))
        await db.commit()


async def test_llm_base_url_change_without_stored_key_is_allowed() -> None:
    cfg = llm_service.ProviderConfig(
        name=f"TEST F05 Ollama {uuid.uuid4().hex[:6]}",
        kind="ollama",
        base_url="http://ollama.f05.invalid:11434",
        model="llama3",
    )
    async with get_sessionmaker()() as db:
        p = await llm_service.create(db, SYSTEM, cfg, None)
        await llm_service.update_provider(
            db, SYSTEM, p, {"base_url": "http://ollama2.f05.invalid:11434"}, None
        )
        assert p.base_url == "http://ollama2.f05.invalid:11434"
        await db.delete(await db.get(AIProvider, p.id))
        await db.commit()


# --------------------------------------------------------------------------- F06


async def test_invocation_output_only_for_the_owner(app) -> None:  # type: ignore[no-untyped-def]
    owner = await make_user("soc_manager")
    other = await make_user("soc_analyst_l1")
    marker = f"PRIVATE-F06-{uuid.uuid4().hex}"
    future = utcnow() + timedelta(days=3650)  # sort first in the newest-first log
    ids = [uuid.uuid4(), uuid.uuid4()]
    async with get_sessionmaker()() as db:
        for i, (uid, task) in enumerate(((owner.id, "copilot_answer"), (None, "triage"))):
            db.add(
                AIInvocation(
                    id=ids[i],
                    created_at=future + timedelta(seconds=i),
                    provider_name="TEST",
                    provider_kind="anthropic",
                    model="m",
                    task=task,
                    status="succeeded",
                    user_id=uid,
                    prompt_sha256="0" * 64,
                    prompt_chars=1,
                    pseudonymized=False,
                    output={"answer": marker},
                )
            )
        await db.commit()
    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as a,
            AsyncClient(transport=t, base_url="http://testserver") as b,
        ):
            await login(a, await make_user("administrator"))  # ai.read, not the owner
            await login(b, other)
            for c in (a, b):
                r = await c.get("/api/v1/ai/invocations", params={"page_size": 5})
                assert r.status_code == 200
                assert marker not in r.text
                rows = {x["id"]: x for x in r.json()["items"]}
                assert str(ids[1]) in rows  # system call: shared metadata
                if c is a:  # audit.read/ai.manage holder: every user's call, metadata only
                    assert rows[str(ids[0])]["task"] == "copilot_answer"
                    assert rows[str(ids[0])]["output"] is None
                else:  # plain ai.read: another user's calls are not listed (H04)
                    assert str(ids[0]) not in rows
            async with AsyncClient(transport=t, base_url="http://testserver") as o:
                await login(o, owner)
                r = await o.get("/api/v1/ai/invocations", params={"page_size": 5})
                rows = {x["id"]: x for x in r.json()["items"]}
                assert rows[str(ids[0])]["output"] == {"answer": marker}  # own call
                assert rows[str(ids[1])]["output"] is None  # system call: metadata only
    finally:
        async with get_sessionmaker()() as db:
            for i in ids:
                row = await db.get(AIInvocation, i)
                if row is not None:
                    await db.delete(row)
            await db.commit()


# --------------------------------------------------------------------------- F15


@pytest.mark.parametrize(
    "host",
    ["2852039166", "0xa9fea9fe", "169.254.43518", "0251.0376.0251.0376", "0xA9.0xFE.0xA9.0xFE"],
)
def test_netguard_catches_numeric_metadata_spellings(host: str) -> None:
    assert netguard._ip(host) == ipaddress.ip_address("169.254.169.254")
    with pytest.raises(netguard.UnsafeDestination):
        netguard.literal_check_not_metadata(f"http://{host}/v1")
    with pytest.raises(ValueError):
        llm_service.ProviderConfig(
            name="TEST F15", kind="ollama", base_url=f"http://{host}", model="m"
        )


def test_netguard_numeric_parsing_does_not_misread_names() -> None:
    assert netguard._ip("example.com") is None
    assert netguard._ip("1e5") is None
    assert netguard._ip("4294967296") is None  # out of range: not an address
    assert netguard._ip("10.1") == ipaddress.ip_address("10.0.0.1")
    with pytest.raises(netguard.UnsafeDestination):
        netguard.literal_check_public_https("https://2130706433/")  # 127.0.0.1


def _no_network(req: httpx.Request) -> httpx.Response:
    raise AssertionError(f"request sent to {req.url}")


async def test_llm_transport_resolves_and_refuses_metadata(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> set[Any]:
        return {ipaddress.ip_address("169.254.169.254")}

    monkeypatch.setattr(netguard, "_resolve", resolve)
    p = providers.OllamaProvider(base_url="http://rebind.f15.invalid:11434", model="m")
    assert p._guard
    p._client = httpx.AsyncClient(base_url=p.base_url, transport=httpx.MockTransport(_no_network))
    checks = await p.test()
    assert checks[0].ok is False and "metadata" in checks[0].detail
    with pytest.raises(providers.ProviderError):
        await p.complete_json(system="s", messages=[], schema={}, max_tokens=256)
    await p.aclose()

    a = providers.AnthropicProvider(api_key="sk-x", base_url="https://rebind.f15.invalid")
    with pytest.raises(providers.ProviderError):
        await a.complete_json(system="s", messages=[], schema={}, max_tokens=256)
    assert (await a.test())[0].ok is False
    await a.aclose()


async def test_llm_transport_allows_ordinary_destinations(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> set[Any]:
        return {ipaddress.ip_address("10.0.0.7")}  # private networks stay allowed

    monkeypatch.setattr(netguard, "_resolve", resolve)
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        return httpx.Response(200, json={"version": "0.1"})

    p = providers.OllamaProvider(base_url="http://ollama.f15.invalid:11434", model="m")
    p._client = httpx.AsyncClient(base_url=p.base_url, transport=httpx.MockTransport(handler))
    r = await p._req("GET", "/api/version")
    assert r.status_code == 200 and seen == ["/api/version"]
    await p.aclose()


# --------------------------------------------------------------------------- F14


def _fake_dns(table: dict[str, list[str]]):  # type: ignore[no-untyped-def]
    async def addresses(host: str, port: int) -> list[str]:
        if host not in table:
            raise OSError("no such host")
        return table[host]

    return addresses


async def test_vet_host_checks_every_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        probe,
        "_addresses",
        _fake_dns(
            {
                "ok.test": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
                "aaaa.test": ["93.184.216.34", "::1"],
                "mixed.test": ["93.184.216.34", "10.0.0.5"],
            }
        ),
    )
    assert await probe.vet_host("ok.test", 443) == "93.184.216.34"
    assert await probe.vet_host("aaaa.test", 443) is None
    assert await probe.vet_host("mixed.test", 443) is None
    assert await probe.vet_host("127.0.0.1", 80) is None
    with pytest.raises(probe.ProbeError):
        await probe.vet_host("missing.test", 443)


async def test_web_probe_connects_to_the_vetted_address(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probe, "_addresses", _fake_dns({"lookalike.test": ["93.184.216.34"]}))
    seen: list[tuple[str, str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.url.host, req.headers["host"], req.extensions.get("sni_hostname")))
        return httpx.Response(200, html="<title>Login</title>")

    out = await probe.web_info(
        "lookalike.test", ["93.184.216.34"], [], transport=httpx.MockTransport(handler)
    )
    assert out["state"] == "live" and out["final_url"] == "https://lookalike.test/"
    # The socket goes to the vetted IP; Host and TLS name stay on the hostname.
    assert seen == [("93.184.216.34", "lookalike.test", "lookalike.test")]


async def test_web_probe_rebinding_and_aaaa_are_refused(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # The earlier A lookup was public, but the connect-time resolution is internal.
    for answer in (["127.0.0.1"], ["93.184.216.34", "::1"]):
        monkeypatch.setattr(probe, "_addresses", _fake_dns({"rebind.test": answer}))
        out = await probe.web_info(
            "rebind.test", ["93.184.216.34"], [], transport=httpx.MockTransport(_no_network)
        )
        assert out["state"] == "private" and out["http_status"] is None


async def test_web_probe_redirect_to_internal_host_is_not_followed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        probe,
        "_addresses",
        _fake_dns({"start.test": ["93.184.216.34"], "inner.test": ["10.1.2.3"]}),
    )
    hosts: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        hosts.append(req.headers["host"])
        return httpx.Response(302, headers={"location": "http://inner.test:8080/admin"})

    out = await probe.web_info(
        "start.test", ["93.184.216.34"], [], transport=httpx.MockTransport(handler)
    )
    assert hosts == ["start.test"]
    assert out["error"] == "redirect to a non-public address not followed"
    assert out["final_url"] == "http://inner.test:8080/admin"


async def test_whois_referral_to_internal_server_is_refused(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probe, "_addresses", _fake_dns({"whois.evil.test": ["192.168.1.1"]}))

    async def no_connect(*a: Any, **kw: Any) -> Any:
        raise AssertionError("connected")

    monkeypatch.setattr(probe.asyncio, "open_connection", no_connect)
    with pytest.raises(probe.ProbeError):
        await probe._whois_query("whois.evil.test", "x.test")
