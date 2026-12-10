"""Cyber news: safe feed parsing, fetching (mocked, no internet), CVE relevance, settings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import httpx
import pytest
from defusedxml.common import DTDForbidden, EntitiesForbidden
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import SYSTEM, login, make_user
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.threat_intelligence.news import service
from vexora.threat_intelligence.news.models import NewsItem
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

NOW = datetime.now(UTC)
RFC822 = NOW.strftime("%a, %d %b %Y %H:%M:%S +0000")
TAG = uuid.uuid4().hex[:8]
CVE_HERE = f"CVE-2026-{int(TAG[:6], 16) % 900000 + 100000}"

RSS = f"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>t</title>
<item><title>TEST-NEWS {TAG} exploited &lt;b&gt;bug&lt;/b&gt;</title>
<link>https://news.test.invalid/{TAG}/a</link><pubDate>{RFC822}</pubDate>
<description>&lt;p&gt;Patch {CVE_HERE} and cve-2021-44228 now&lt;/p&gt;</description></item>
<item><title>plain http is dropped</title><link>http://news.test.invalid/x</link></item>
</channel></rss>""".encode()

ATOM = f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>
<entry><title>TEST-NEWS {TAG} atom entry</title>
<link rel="alternate" href="https://news.test.invalid/{TAG}/b"/>
<updated>{NOW.isoformat()}</updated><summary>No CVE here</summary></entry>
</feed>""".encode()


def test_feed_boilerplate_is_removed() -> None:
    rss = (
        b"<rss><channel><item><title>x</title><link>https://n.test.invalid/1</link>"
        b"<description>Real text. The post x appeared first on SecurityWeek .</description>"
        b"</item></channel></rss>"
    )
    assert service.parse(rss)[0]["summary"] == "Real text."


def test_parse_rss_atom_and_reject_hostile_xml() -> None:
    items = service.parse(RSS)
    assert len(items) == 1  # the http:// link is dropped
    i = items[0]
    assert i["title"] == f"TEST-NEWS {TAG} exploited bug"  # HTML stripped
    assert i["summary"] == f"Patch {CVE_HERE} and cve-2021-44228 now"
    assert i["cves"] == sorted({CVE_HERE, "CVE-2021-44228"})
    assert i["published_at"] is not None
    a = service.parse(ATOM)
    assert a[0]["url"].endswith("/b") and a[0]["cves"] == []
    bomb = b"""<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>
<rss><channel><item><title>&b;</title></item></channel></rss>"""
    with pytest.raises((DTDForbidden, EntitiesForbidden)):
        service.parse(bomb)
    xxe = b"""<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<rss><channel><item><title>&x;</title></item></channel></rss>"""
    with pytest.raises((DTDForbidden, EntitiesForbidden)):
        service.parse(xxe)


async def _cleanup() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(NewsItem).where(NewsItem.title.like(f"TEST-NEWS {TAG}%")))
        await db.execute(
            delete(SystemSetting).where(
                SystemSetting.key.in_([service.SETTINGS_KEY, service.STATE_KEY])
            )
        )
        await db.commit()


async def test_fetch_relevance_settings_and_rbac(app) -> None:  # type: ignore[no-untyped-def]
    await _cleanup()
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        assert req.headers["user-agent"] == "vexora-news/1.0"
        if "cisa" in req.url.host:
            return httpx.Response(200, content=RSS)
        if "sans" in req.url.host:
            return httpx.Response(200, content=ATOM)
        return httpx.Response(503)

    async with get_sessionmaker()() as db:
        res = await service.fetch(
            db, ["cisa", "sans_isc", "krebs"], transport=httpx.MockTransport(handler)
        )
        assert res["cisa"] == {"items": 1, "new": 1} and res["sans_isc"]["new"] == 1
        assert res["krebs"] == {"error": "HTTP 503"}
        again = await service.fetch(db, ["cisa"], transport=httpx.MockTransport(handler))
        assert again["cisa"]["new"] == 0  # deduplicated by URL
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST news wazuh {TAG}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        db.add(
            VulnerabilityFinding(
                connector_id=c.id,
                asset=f"news-host-{TAG}",
                cve=CVE_HERE,
                package_name="openssl",
                package_version="1",
                severity="critical",
                status="active",
                first_seen=NOW,
                last_seen=NOW,
            )
        )
        await db.commit()
    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as adm,
            AsyncClient(transport=t, base_url="http://testserver") as l1,
        ):
            await login(adm, await make_user("super_admin"))
            await login(l1, await make_user("soc_analyst_l1"))
            body = (await l1.get("/api/v1/news", params={"q": f"TEST-NEWS {TAG}"})).json()
            assert body["enabled"] is False and len(body["items"]) == 2
            rel = (
                await l1.get("/api/v1/news", params={"q": f"TEST-NEWS {TAG}", "relevant": True})
            ).json()["items"]
            assert len(rel) == 1 and rel[0]["affects"] == {CVE_HERE: 1}
            assert rel[0]["source_name"] == "CISA advisories"
            assert (await adm.post("/api/v1/news/refresh")).status_code == 422  # disabled
            assert (
                await l1.put("/api/v1/news/settings", json={"enabled": True})
            ).status_code == 403
            bad = await adm.put("/api/v1/news/settings", json={"sources": ["evil"]})
            assert bad.status_code == 422
            ok = await adm.put("/api/v1/news/settings", json={"enabled": True, "sources": ["cisa"]})
            assert ok.json()["enabled"] is True
            s = (await l1.get("/api/v1/news/settings")).json()
            assert s["sources"] == ["cisa"] and {x["key"] for x in s["available"]} >= {"cisa"}
            assert all(x["url"].startswith("https://") for x in s["available"])
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(
                delete(VulnerabilityFinding).where(VulnerabilityFinding.cve == CVE_HERE)
            )
            await db.commit()
        await _cleanup()
