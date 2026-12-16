from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.threat_intelligence.brand import lookalike as lk
from vexora.threat_intelligence.brand import probe, service
from vexora.threat_intelligence.brand.models import BrandLookalike, BrandMonitor


def test_candidates_cover_the_usual_tricks() -> None:
    c = lk.candidates("clarus-it.co.id")
    assert c["clarus-lt.co.id"][0] in ("homoglyph", "replacement")
    assert c["clarusit.co.id"][0] == "omission"
    assert c["clarus-it.com"][0] == "tld-swap"
    assert c["clarus-it-login.co.id"][0] == "brand+word"
    idn = [d for d, (t, _) in c.items() if t == "idn-homoglyph"]
    assert idn and all(d.startswith("xn--") for d in idn)
    assert "clarus-it.co.id" not in c
    assert all(lk.valid_domain(d) for d in c)
    assert lk.split("a.b.example.co.id") == ("a.b.example", "co.id")
    assert lk.registrable("*.login.clarus-lt.co.id") == "clarus-lt.co.id"
    assert lk.ct_match("vpn.clarus-lt.co.id", ["clarus-it"], []) == "ct-typo"
    assert lk.ct_match("clarus-secure.net", ["clarus-it"], ["clarus"]) == "ct-keyword"
    assert lk.ct_match("example.org", ["clarus-it"], ["clarus"]) is None
    assert lk.distance("clarus", "calrus") == 1
    assert lk.defang("evil.co.id") == "evil[.]co[.]id"


def test_registration_parsers() -> None:
    doc = {
        "events": [
            {"eventAction": "registration", "eventDate": "2026-12-01T08:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-12-01T08:00:00Z"},
        ],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Reg Inc"]]]}
        ],
    }
    r = probe.parse_rdap(doc)
    assert r["registered_at"].isoformat().startswith("2026-12-01T08:00")
    assert r["registrar"] == "Reg Inc" and r["expires_at"].year == 2027
    w = probe.parse_whois("Domain: x.co.id\nCreated On: 2026-11-30 10:00:00\nRegistrar: PANDI\n")
    assert w["registered_at"].day == 30 and w["registrar"] == "PANDI"


async def test_web_probe_reports_status_and_never_probes_private_addresses(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[str] = []

    async def addresses(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]  # no real DNS in tests

    monkeypatch.setattr(probe, "_addresses", addresses)

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(f"{req.url.scheme}://{req.headers['host']}{req.url.path}")
        if req.headers["host"] == "clarus-lt.co.id":
            return httpx.Response(200, html="<html><title>Clarus IT - Login</title>Sign in</html>")
        return httpx.Response(404)

    t = httpx.MockTransport(handler)
    live = await probe.web_info(
        "clarus-lt.co.id", ["93.184.216.34"], ["clarus-it.co.id"], transport=t
    )
    assert live["state"] == "live" and live["http_status"] == 200
    assert live["title"] == "Clarus IT - Login" and live["http_url"].startswith("https://")
    private = await probe.web_info("x.co.id", ["10.0.0.5"], ["clarus-it.co.id"], transport=t)
    assert private["state"] == "private" and calls == ["https://clarus-lt.co.id/"]

    def redirect(req: httpx.Request) -> httpx.Response:
        if req.headers["host"] == "clarusit.co.id":
            return httpx.Response(301, headers={"location": "https://www.clarus-it.co.id/"})
        return httpx.Response(200, html="<title>Clarus</title>")

    r = await probe.web_info(
        "clarusit.co.id",
        ["93.184.216.34"],
        ["clarus-it.co.id"],
        transport=httpx.MockTransport(redirect),
    )
    assert r["state"] == "redirect_official" and r["http_status"] == 200
    assert r["final_url"] == "https://www.clarus-it.co.id/"

    def parked(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, html="<title>x</title>This domain may be for sale")

    p = await probe.web_info(
        "clarus-it.xyz",
        ["93.184.216.34"],
        ["clarus-it.co.id"],
        transport=httpx.MockTransport(parked),
    )
    assert p["state"] == "parked"


def _fake_facts(registered_days_ago: int = 3) -> dict[str, Any]:
    return {
        "dns": {
            "registered": True,
            "a": ["93.184.216.34"],
            "mx": ["mx.evil.test"],
            "ns": ["ns1.evil.test"],
        },
        "web": {
            "state": "live",
            "http_status": 200,
            "http_url": "https://clarus-lt.co.id/",
            "final_url": "https://clarus-lt.co.id/",
            "title": "Clarus IT Login",
            "error": None,
        },
        "registration": {
            "registered_at": utcnow() - timedelta(days=registered_days_ago),
            "expires_at": None,
            "registrar": "Example Registrar",
            "source": "rdap",
            "error": None,
        },
    }


def test_score_and_history() -> None:
    m = BrandMonitor(name="Clarus IT", domains=["clarus-it.co.id"], keywords=["clarus"])
    row = BrandLookalike(
        domain="clarus-lt.co.id",
        technique="homoglyph",
        registered=True,
        a_records=[],
        mx_records=[],
        ns_records=[],
        web_state="pending",
        risk=0,
        risk_level="low",
        reasons=[],
        history=[],
        imitates="clarus-it.co.id",
    )
    notify: list[Any] = []
    service.apply(row, m, _fake_facts(), notify=notify)
    assert row.risk_level == "critical" and notify == [row]
    assert any("registered 3 days ago" in r for r in row.reasons)
    assert "page title names your brand" in row.reasons
    facts = _fake_facts()
    facts["web"] = {**facts["web"], "state": "http_error", "http_status": 404, "title": None}
    service.apply(row, m, facts, notify=notify)
    changes = [h["change"] for h in row.history]
    assert "HTTP 200 → 404" in changes and "Live website → Web server error" in changes
    assert len(notify) == 1  # still risky: no second notification


@pytest.fixture
def fake_net(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def facts(row: Any, official: list[str], due: bool) -> dict[str, Any]:
        f = _fake_facts()
        if not due:
            f.pop("registration")
        return f

    monkeypatch.setattr(service, "gather_facts", facts)


async def test_api_rbac_check_and_stats(app, fake_net) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        name = f"Clarus {uuid.uuid4().hex[:6]}"
        body = {"name": name, "domains": ["https://www.Clarus-IT.co.id/"], "keywords": ["clarus"]}
        assert (await l1.post("/api/v1/brand/monitors", json=body)).status_code == 403
        bad = await l2.post("/api/v1/brand/monitors", json={**body, "domains": ["not a domain"]})
        assert bad.status_code == 422
        r = await l2.post("/api/v1/brand/monitors", json=body)
        assert r.status_code == 201, r.text
        mon = r.json()
        assert mon["domains"] == ["clarus-it.co.id"] and mon["scan_pending"] is True
        assert "triage" not in (await l1.get("/api/v1/brand/lookalikes")).json()
        async with get_sessionmaker()() as db:
            row = BrandLookalike(
                id=uuid.uuid4(),
                monitor_id=uuid.UUID(mon["id"]),
                domain="clarus-lt.co.id",
                technique="homoglyph",
                source="permutation",
                imitates="clarus-it.co.id",
                first_seen_at=utcnow(),
                next_check_at=utcnow() + timedelta(hours=1),
                registered=True,
                a_records=[],
                mx_records=[],
                ns_records=[],
                web_state="pending",
                risk=0,
                risk_level="low",
                reasons=[],
                history=[],
            )
            db.add(row)
            await db.commit()
        rid = str(row.id)
        assert (await l1.post(f"/api/v1/brand/lookalikes/{rid}/check")).status_code == 403
        r = await l2.post(f"/api/v1/brand/lookalikes/{rid}/check")
        assert r.status_code == 200, r.text
        got = r.json()
        assert got["http_status"] == 200 and got["web_state"] == "live"
        assert got["registrar"] == "Example Registrar" and got["registered_at"]
        assert got["defanged"] == "clarus-lt[.]co[.]id" and got["risk_level"] in (
            "high",
            "critical",
        )
        assert "triage" not in got and "notes" not in got
        lst = (await l1.get("/api/v1/brand/lookalikes", params={"monitor_id": mon["id"]})).json()
        assert [i["domain"] for i in lst["items"]] == ["clarus-lt.co.id"]
        assert lst["stats"]["live"] == 1 and lst["stats"]["registered_30d"] == 1
        assert (await l2.post("/api/v1/brand/lookalikes", json={})).status_code == 405
        assert (await l2.delete(f"/api/v1/brand/monitors/{mon['id']}")).status_code == 204
        async with get_sessionmaker()() as db:
            assert await db.get(BrandLookalike, uuid.UUID(rid)) is None


async def test_tick_discovers_registered_candidates(monkeypatch, fake_net) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        lk,
        "candidates",
        lambda off: {
            "exarnple.com": ("homoglyph", None),
            "examp1e.com": ("homoglyph", None),
            "example.net": ("tld-swap", None),
        },
    )

    async def query(r: Any, name: str, rtype: str) -> list[str] | None:
        return ["ns1.test"] if name in ("exarnple.com", "example.net") else None

    async def no_ct(keyword: str, **kw: Any) -> list[Any]:
        return [("login.examp1e-secure.com", utcnow())]

    monkeypatch.setattr(probe, "_query", query)
    monkeypatch.setattr(probe, "ct_search", no_ct)
    async with get_sessionmaker()() as db:
        m = BrandMonitor(
            id=uuid.uuid4(),
            name=f"Ex {uuid.uuid4().hex[:6]}",
            domains=["example.com"],
            keywords=["examp1e"],
        )
        db.add(m)
        await db.commit()
        out = await service.tick(db)
        assert out["checked"] >= 3
        rows = (
            await db.scalars(select(BrandLookalike).where(BrandLookalike.monitor_id == m.id))
        ).all()
        assert {r.domain: r.source for r in rows} == {
            "exarnple.com": "permutation",
            "example.net": "permutation",
            "examp1e-secure.com": "ct",
        }
        assert all(r.last_checked_at and r.http_status == 200 for r in rows)
        await db.refresh(m)
        assert m.last_scan["registered"] == 2 and m.last_ct["new"] == 1
        again = await service.tick(db)  # nothing due: discovery and CT are not repeated
        assert again["checked"] == 0
        await db.delete(m)
        await db.commit()
