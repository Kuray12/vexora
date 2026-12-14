"""NVD (NIST) enrichment and AbuseIPDB reputation, against mock APIs only."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import service as correlation
from vexora.threat_intelligence.threat_intel import adapters as ad
from vexora.threat_intelligence.threat_intel.models import CveIntel, Indicator, IpReputation
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding


def nvd_item(cve: str, score: float = 9.8) -> dict[str, Any]:
    return {
        "cve": {
            "id": cve,
            "vulnStatus": "Analyzed",
            "published": "2099-01-02T10:00:00.000",
            "lastModified": "2099-02-03T10:00:00.000",
            "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": f"{cve} RCE"}],
            "weaknesses": [
                {
                    "description": [
                        {"lang": "en", "value": "CWE-787"},
                        {"lang": "en", "value": "NVD-CWE-noinfo"},
                    ]
                }
            ],
            "metrics": {
                "cvssMetricV2": [
                    {"type": "Primary", "cvssData": {"version": "2.0", "baseScore": 5.0}}
                ],
                "cvssMetricV31": [
                    {
                        "type": "Secondary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 1.0,
                            "baseSeverity": "LOW",
                            "vectorString": "AV:L",
                        },
                    },
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": score,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L",
                        },
                    },
                ],
            },
            "references": [{"url": "https://example.test/advisory"}],
        }
    }


def test_parse_nvd_prefers_cvss31_primary_and_english() -> None:
    r = ad.parse_nvd(nvd_item("cve-2099-0001"))
    assert r is not None
    assert r["cve"] == "CVE-2099-0001" and r["nvd_cvss_score"] == 9.8
    assert r["nvd_cvss_version"] == "3.1" and r["nvd_cvss_vector"] == "CVSS:3.1/AV:N/AC:L"
    assert r["nvd_severity"] == "critical" and r["nvd_cwe"] == ["CWE-787"]
    assert r["nvd_description"] == "cve-2099-0001 RCE" and r["nvd_published"].year == 2099
    assert ad.parse_nvd({"cve": {"id": "not-a-cve"}}) is None


async def test_nvd_and_abuseipdb_adapters() -> None:
    seen: list[httpx.Request] = []

    def nvd(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.params.get("cveId") == "CVE-2021-44228":
            return httpx.Response(200, json={"vulnerabilities": [nvd_item("CVE-2021-44228")]})
        if "lastModStartDate" in req.url.params:
            start = int(req.url.params["startIndex"])
            items = [nvd_item(f"CVE-2099-{i:04d}") for i in range(start, start + 2)]
            return httpx.Response(
                200, json={"vulnerabilities": items, "resultsPerPage": 2, "totalResults": 3}
            )
        return httpx.Response(200, json={"vulnerabilities": []})

    keyed = ad.NvdSource(api_key="k" * 20, transport=httpx.MockTransport(nvd), delay=0)
    res = await keyed.test_connection()
    assert res.ok and "API key accepted" in res.checks[-1].detail
    assert seen[-1].headers["apiKey"] == "k" * 20
    anon = ad.NvdSource(transport=httpx.MockTransport(nvd), delay=0)
    assert "no API key" in (await anon.test_connection()).checks[-1].detail
    assert "apiKey" not in seen[-1].headers
    assert await anon.by_cve("CVE-2099-9999") is None
    now = datetime.now(UTC)
    items, nxt = await anon.modified(now - timedelta(days=1), now)
    assert len(items) == 2 and nxt == 2
    items, nxt = await anon.modified(now - timedelta(days=1), now, nxt)
    assert nxt is None

    def abuse(req: httpx.Request) -> httpx.Response:
        assert req.headers["Key"] == "secret-key"
        if req.url.path == "/api/v2/blacklist":
            assert req.url.params["confidenceMinimum"] == "90"
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "ipAddress": "185.220.101.1",
                            "abuseConfidenceScore": 100,
                            "lastReportedAt": "2099-01-01T00:00:00+00:00",
                        },
                        {"ipAddress": "not-an-ip", "abuseConfidenceScore": 100},
                    ]
                },
            )
        return httpx.Response(
            200,
            json={"data": {"ipAddress": req.url.params["ipAddress"], "abuseConfidenceScore": 0}},
        )

    src = ad.AbuseIPDBSource(api_key="secret-key", transport=httpx.MockTransport(abuse))
    assert (await src.test_connection()).ok
    bl = await src.blacklist(90)
    assert [(i.type, i.key, i.confidence) for i in bl] == [("ip", "185.220.101.1", 100)]
    assert (await src.check("9.9.9.9"))["abuseConfidenceScore"] == 0


async def _connector(adm: AsyncClient, body: dict[str, Any]) -> uuid.UUID:
    r = await adm.post(
        "/api/v1/integrations/connectors", json={"sync_interval_seconds": 3600, **body}
    )
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


async def test_nvd_sync_enriches_known_cves_once(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:4].upper()
    tag_digits = str(int(tag, 16)).zfill(5)[:5]
    on_asset, missing, kev_only = (
        f"CVE-2098-{tag_digits}1",
        f"CVE-2098-{tag_digits}2",
        f"CVE-2098-{tag_digits}3",
    )
    asked: list[str] = []

    def nvd(req: httpx.Request) -> httpx.Response:
        cve = req.url.params.get("cveId")
        if cve:
            asked.append(cve)
        if cve in (on_asset, kev_only, "CVE-2021-44228"):
            return httpx.Response(200, json={"vulnerabilities": [nvd_item(cve, 8.1)]})
        if (
            "lastModStartDate" in req.url.params
        ):  # incremental: on_asset re-scored, unrelated ignored
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 2,
                    "totalResults": 2,
                    "vulnerabilities": [nvd_item(on_asset, 9.9), nvd_item("CVE-2097-0001")],
                },
            )
        return httpx.Response(200, json={"vulnerabilities": []})

    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: ad.NvdSource(api_key="k" * 20, transport=httpx.MockTransport(nvd), delay=0),
    )
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(adm, await make_user("administrator"))
        await login(l1, await make_user("soc_analyst_l1"))
        cid = await _connector(
            adm,
            {
                "name": f"TEST NVD {tag}",
                "vendor": "nist",
                "product": "nvd",
                "config": {},
                "credentials": {},
            },
        )
        async with get_sessionmaker()() as db:
            for cve in (on_asset, missing):
                db.add(
                    VulnerabilityFinding(
                        connector_id=cid,
                        asset=f"h-{tag}",
                        cve=cve,
                        package_name="openssl",
                        package_version="1",
                        severity="critical",
                        status="active",
                        first_seen=datetime.now(UTC),
                        last_seen=datetime.now(UTC),
                    )
                )
            db.add(CveIntel(cve=kev_only, kev=True))
            await db.commit()
            job = await integrations.sync(db, await db.get(Connector, cid))
            assert job.status == "succeeded", job.error
            rows = {
                r.cve: r
                for r in (
                    await db.scalars(
                        select(CveIntel).where(CveIntel.cve.in_([on_asset, missing, kev_only]))
                    )
                ).all()
            }
            assert rows[on_asset].nvd_cvss_score == 8.1 and rows[on_asset].nvd_cwe == ["CWE-787"]
            assert rows[kev_only].nvd_cvss_score == 8.1 and rows[kev_only].kev is True
            assert rows[missing].nvd_status == "not_found" and rows[missing].nvd_fetched_at
            assert {on_asset, missing, kev_only} <= set(asked)
            asked.clear()
            job2 = await integrations.sync(db, await db.get(Connector, cid))
            assert job2.status == "succeeded", job2.error
            assert not ({on_asset, missing, kev_only} & set(asked))  # not re-requested
            await db.refresh(rows[on_asset])
            assert rows[on_asset].nvd_cvss_score == 9.9  # incremental change applied
            assert await db.get(CveIntel, "CVE-2097-0001") is None  # unrelated CVEs not stored
        resp = await l1.get("/api/v1/vulnerabilities/cves", params={"q": on_asset})
        assert resp.status_code == 200, resp.text
        page = resp.json()
        row = next(x for x in page["items"] if x["cve"] == on_asset)
        assert row["nvd"]["cvss_vector"] == "CVSS:3.1/AV:N/AC:L" and row["nvd"]["found"] is True
        assert (await adm.post(f"/api/v1/integrations/connectors/{cid}/test")).json()["ok"] is True
        r = await adm.patch(f"/api/v1/integrations/connectors/{cid}", json={"enabled": True})
        assert r.status_code == 200, r.text
        stats = (await l1.get("/api/v1/vulnerabilities/stats")).json()
        assert stats["enrichment"]["nvd_enabled"] is True


async def test_abuseipdb_blacklist_and_opt_in_checks(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[str] = []
    bad_ip = "9.9.9.10"

    def abuse(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.path + ":" + req.url.params.get("ipAddress", ""))
        if req.url.path == "/api/v2/blacklist":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "ipAddress": "185.220.101.77",
                            "abuseConfidenceScore": 100,
                            "lastReportedAt": "2099-01-01T00:00:00+00:00",
                        }
                    ]
                },
            )
        ip = req.url.params["ipAddress"]
        score = 97 if ip == bad_ip else 0
        return httpx.Response(
            200,
            json={
                "data": {
                    "ipAddress": ip,
                    "abuseConfidenceScore": score,
                    "totalReports": 12 if score else 0,
                    "countryCode": "NL",
                    "isp": "Example ISP",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isWhitelisted": False,
                    "lastReportedAt": "2099-01-01T00:00:00+00:00",
                }
            },
        )

    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: ad.AbuseIPDBSource(api_key="x" * 20, transport=httpx.MockTransport(abuse)),
    )
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [
            *a.entities,
            {"type": "ip", "value": bad_ip},
            {"type": "ip", "value": "10.0.0.5"},
        ]
        await db.commit()
        await correlation.link_alerts(db, ids)
        await db.commit()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(adm, await make_user("administrator"))
        await login(l1, await make_user("soc_analyst_l1"))
        base = {"vendor": "abuseipdb", "product": "abuseipdb", "credentials": {"api_key": "x" * 20}}
        off = await _connector(
            adm, {**base, "name": f"TEST AbuseIPDB off {uuid.uuid4().hex[:4]}", "config": {}}
        )
        async with get_sessionmaker()() as db:
            job = await integrations.sync(db, await db.get(Connector, off))
            assert job.status == "succeeded", job.error
        assert not [c for c in calls if c.startswith("/api/v2/check")]  # default: no IPs sent out
        on = await _connector(
            adm,
            {
                **base,
                "name": f"TEST AbuseIPDB on {uuid.uuid4().hex[:4]}",
                "config": {"check_observed_ips": "true", "import_blacklist": False},
            },
        )
        calls.clear()
        async with get_sessionmaker()() as db:
            job = await integrations.sync(db, await db.get(Connector, on))
            assert job.status == "succeeded", job.error
            assert f"/api/v2/check:{bad_ip}" in calls
            assert "/api/v2/check:10.0.0.5" not in calls  # private addresses never sent
            assert "/api/v2/blacklist:" not in calls
            rep = await db.get(IpReputation, (on, bad_ip))
            assert rep is not None and rep.score == 97 and rep.country == "NL"
            ind = (
                await db.scalars(
                    select(Indicator).where(Indicator.connector_id == on, Indicator.key == bad_ip)
                )
            ).one()
            assert ind.confidence == 97
            bl = (
                await db.scalars(
                    select(Indicator).where(
                        Indicator.connector_id == off, Indicator.key == "185.220.101.77"
                    )
                )
            ).one()
            assert bl.expires_at is not None
            calls.clear()
            await integrations.sync(db, await db.get(Connector, on))
            await integrations.sync(db, await db.get(Connector, off))
            assert f"/api/v2/check:{bad_ip}" not in calls  # checked < 24 h ago
            assert "/api/v2/blacklist:" not in calls  # blacklist at most once per 20 h
        resp = await l1.get(f"/api/v1/alerts/{ids[0]}/context")
        assert "ip_reputation" in resp.json(), resp.text[:600]
        ctx = resp.json()
        assert any(r["ip"] == bad_ip and r["score"] == 97 for r in ctx["ip_reputation"])
        assert any(m["indicator"]["value"] == bad_ip for m in ctx["threat_intel"])
