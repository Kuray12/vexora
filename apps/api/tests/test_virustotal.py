"""VirusTotal reputation lookups of alert observables, against a mock API only."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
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
from vexora.threat_intelligence.threat_intel.models import Indicator, VirusTotalReport

BAD_IP = "9.9.9.11"
CLEAN_DOMAIN = "clean-vexora-test.example"
BAD_HASH = "a" * 64
URL = "https://evil-vexora-test.example/dl?token=secret"


def report(malicious: int, *, label: str | None = None) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "last_analysis_stats": {
            "malicious": malicious,
            "suspicious": 1,
            "harmless": 60 - malicious,
            "undetected": 10,
        },
        "reputation": -40 if malicious else 5,
        "last_analysis_date": 4070908800,
        "tags": ["c2"] if malicious else [],
        "country": "NL",
        "as_owner": "Example AS",
    }
    if label:
        attrs["popular_threat_classification"] = {"suggested_threat_label": label}
    return {"data": {"attributes": attrs}}


class FakeVT:
    """Mock API v3: records every looked-up path."""

    def __init__(self, status: int = 200) -> None:
        self.paths: list[str] = []
        self.status = status

    def __call__(self, req: httpx.Request) -> httpx.Response:
        assert req.headers["x-apikey"] == "k" * 20
        self.paths.append(req.url.path)
        if self.status != 200:
            return httpx.Response(self.status, json={"error": {"code": "QuotaExceededError"}})
        if req.url.path.endswith(f"/ip_addresses/{BAD_IP}"):
            return httpx.Response(200, json=report(12))
        if req.url.path.endswith(f"/files/{BAD_HASH}"):
            return httpx.Response(200, json=report(40, label="trojan.emotet/heodo"))
        if req.url.path.endswith(f"/domains/{CLEAN_DOMAIN}"):
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        return httpx.Response(200, json=report(0))

    def looked_up(self, fragment: str) -> bool:
        return any(fragment in p for p in self.paths)


def source(fake: FakeVT) -> ad.VirusTotalSource:
    return ad.VirusTotalSource(api_key="k" * 20, transport=httpx.MockTransport(fake))


async def test_adapter_parses_reports_and_maps_errors() -> None:
    fake = FakeVT()
    vt = source(fake)
    assert (await vt.test_connection()).ok
    r = await vt.lookup("file_hash", BAD_HASH)
    assert r["found"] and r["malicious"] == 40 and r["label"] == "trojan.emotet/heodo"
    assert r["owner"] == "Example AS" and r["country"] == "NL" and r["tags"] == ["c2"]
    assert await vt.lookup("domain", CLEAN_DOMAIN) == {"found": False}
    await vt.lookup("url", URL)
    assert fake.paths[-1] == f"/api/v3/urls/{ad.vt_object_id('url', URL)}"
    assert "=" not in ad.vt_object_id("url", URL)
    assert ad.vt_gui_url("ip", BAD_IP) == f"https://www.virustotal.com/gui/ip-address/{BAD_IP}"
    with pytest.raises(ad.VTQuotaExceeded):
        await source(FakeVT(status=429)).lookup("ip", BAD_IP)
    with pytest.raises(ad.ConnectorError):
        await source(FakeVT(status=401)).lookup("ip", BAD_IP)


async def _connector(adm: AsyncClient, config: dict[str, Any]) -> uuid.UUID:
    r = await adm.post(
        "/api/v1/integrations/connectors",
        json={
            "name": f"TEST VirusTotal {uuid.uuid4().hex[:6]}",
            "vendor": "virustotal",
            "product": "virustotal",
            "config": config,
            "credentials": {"api_key": "k" * 20},
            "sync_interval_seconds": 300,
        },
    )
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


async def test_sync_looks_up_alert_observables(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    fake = FakeVT()
    monkeypatch.setattr(integrations, "build_adapter", lambda c, **kw: source(fake))
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [
            *a.entities,
            {"type": "ip", "value": BAD_IP},
            {"type": "ip", "value": "10.0.0.6"},
            {"type": "domain", "value": CLEAN_DOMAIN},
            {"type": "domain", "value": "fileserver.corp"},
            {"type": "file_hash", "value": BAD_HASH.upper()},
            {"type": "url", "value": URL},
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
        cid = await _connector(adm, {"lookups_per_sync": 500})
        async with get_sessionmaker()() as db:
            job = await integrations.sync(db, await db.get(Connector, cid))
            assert job.status == "succeeded", job.error
            assert fake.looked_up(f"/ip_addresses/{BAD_IP}")
            assert fake.looked_up(f"/files/{BAD_HASH}")  # normalised to lower case
            assert fake.looked_up(f"/domains/{CLEAN_DOMAIN}")
            assert not fake.looked_up("10.0.0.6")  # private addresses never sent
            assert not fake.looked_up("fileserver.corp")  # internal names never sent
            assert not fake.looked_up("/urls/")  # URLs are opt-in
            rep = await db.get(VirusTotalReport, (cid, "ip", BAD_IP))
            assert rep is not None and rep.malicious == 12 and rep.owner == "Example AS"
            unknown = await db.get(VirusTotalReport, (cid, "domain", CLEAN_DOMAIN))
            assert unknown is not None and unknown.found is False
            keys = set(
                (await db.scalars(select(Indicator.key).where(Indicator.connector_id == cid))).all()
            )
            assert {BAD_IP, BAD_HASH} <= keys and CLEAN_DOMAIN not in keys
            fake.paths.clear()
            await integrations.sync(db, await db.get(Connector, cid))
            assert not fake.looked_up(BAD_IP)  # checked less than recheck_hours ago
        ctx = (await l1.get(f"/api/v1/alerts/{ids[0]}/context")).json()
        vt = {r["value"]: r for r in ctx["virustotal"]}
        assert vt[BAD_HASH]["label"] == "trojan.emotet/heodo"
        assert vt[BAD_IP]["url"] == f"https://www.virustotal.com/gui/ip-address/{BAD_IP}"


async def test_sync_respects_daily_quota_and_429(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    fake = FakeVT()
    monkeypatch.setattr(integrations, "build_adapter", lambda c, **kw: source(fake))
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [
            *a.entities,
            {"type": "ip", "value": "9.9.9.12"},
            {"type": "ip", "value": "9.9.9.13"},
        ]
        await db.commit()
        await correlation.link_alerts(db, ids)
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        capped = await _connector(adm, {"lookups_per_sync": 50, "daily_quota": 1})
        limited = await _connector(adm, {"lookups_per_sync": 50})
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, capped)
        await integrations.sync(db, c)
        assert len(fake.paths) == 1 and c.cursor["lookups_today"] == 1
        fake.paths.clear()
        await integrations.sync(db, c)
        assert fake.paths == []  # daily quota used up
        fake.status = 429
        c = await db.get(Connector, limited)
        job = await integrations.sync(db, c)
        assert job.status == "succeeded", job.error  # quota is not a failure
        assert len(fake.paths) == 1 and "quota_exceeded_at" in c.cursor
