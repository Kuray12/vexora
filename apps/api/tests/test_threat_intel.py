"""Phase 6b/6c: threat intel sources, matching, vulnerabilities, hunting.

All source responses are SYNTHETIC TEST FIXTURES served by in-process mocks.
Indicator values use documentation ranges (RFC 5737 / example domains).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import SYSTEM, login, make_user
from tests.test_ai import make_run_with_alerts
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.ai_intelligence.orchestration import agents as ag
from vexora.ai_intelligence.orchestration import reasoning
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import service as correlation
from vexora.threat_intelligence.threat_intel import adapters as ad
from vexora.threat_intelligence.threat_intel.models import CveIntel, Indicator
from vexora.threat_intelligence.vulnerabilities import service as vulns
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

NOW = datetime.now(UTC)


def mock(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


# --------------------------------------------------------------------------- adapters


async def test_misp_maps_types_tags_and_pages() -> None:
    bodies: list[dict] = []

    def h(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "test-only-misp-key"
        body = json.loads(req.content)
        bodies.append(body)
        attrs = [
            {
                "type": "ip-dst|port",
                "value": "203.0.113.10|443",
                "uuid": "u1",
                "timestamp": "1763500000",
                "Tag": [{"name": "tlp:amber"}],
                "Event": {"info": "TEST FIXTURE C2 campaign"},
            },
            {
                "type": "filename|sha256",
                "value": "a.exe|" + "ab" * 32,
                "uuid": "u2",
                "timestamp": "1763500000",
            },
            {"type": "domain", "value": "Bad.Example.", "uuid": "u3", "timestamp": "1763500000"},
            {"type": "comment", "value": "ignored", "uuid": "u4"},
        ]
        return httpx.Response(200, json={"response": {"Attribute": attrs}})

    src = ad.MISPSource(
        url="https://misp.test.invalid", api_key="test-only-misp-key", transport=mock(h)
    )
    items, nxt = await src.fetch(NOW - timedelta(days=1), None)
    assert [(i.type, i.key) for i in items] == [
        ("ip", "203.0.113.10"),
        ("file_hash", "ab" * 32),
        ("domain", "bad.example"),
    ]
    assert items[0].tlp == "tlp:amber" and items[0].threat == "TEST FIXTURE C2 campaign"
    assert nxt is None and bodies[0]["to_ids"] == 1 and bodies[0]["page"] == 1


async def test_opencti_parses_simple_stix_only() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer test-only-token"
        edges = [
            {
                "node": {
                    "id": "i1",
                    "standard_id": "indicator--1",
                    "name": "TEST FIXTURE bad IP",
                    "pattern": "[ipv4-addr:value = '198.51.100.20']",
                    "confidence": 80,
                    "objectLabel": [{"value": "c2"}],
                    "objectMarking": [{"definition": "TLP:GREEN"}],
                    "updated_at": "2026-11-18T00:00:00Z",
                    "valid_until": "2099-01-01T00:00:00Z",
                }
            },
            {"node": {"id": "i2", "pattern": "[file:hashes.'SHA-256' = '" + "cd" * 32 + "']"}},
            {
                "node": {
                    "id": "i3",
                    "pattern": "[ipv4-addr:value = '1.2.3.4'] AND [url:value = 'x']",
                }
            },
        ]
        return httpx.Response(
            200,
            json={
                "data": {
                    "indicators": {
                        "edges": edges,
                        "pageInfo": {"endCursor": "c1", "hasNextPage": True},
                    }
                }
            },
        )

    src = ad.OpenCTISource(
        url="https://octi.test.invalid", api_token="test-only-token", transport=mock(h)
    )
    items, nxt = await src.fetch(NOW - timedelta(days=1), None)
    assert [(i.type, i.key) for i in items] == [("ip", "198.51.100.20"), ("file_hash", "cd" * 32)]
    assert items[0].confidence == 80 and items[0].tlp == "tlp:green" and nxt == "c1"


async def test_threatfox_urlhaus_otx_and_feeds() -> None:
    def tf(req: httpx.Request) -> httpx.Response:
        assert req.headers["auth-key"] == "test-only-auth-key"
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "id": 1,
                        "ioc": "192.0.2.55:8080",
                        "ioc_type": "ip:port",
                        "malware_printable": "TEST FIXTURE Bot",
                        "threat_type": "botnet_cc",
                        "confidence_level": 75,
                        "first_seen": NOW.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    },
                    {
                        "id": 2,
                        "ioc": "old.example",
                        "ioc_type": "domain",
                        "first_seen": "2020-01-01 00:00:00 UTC",
                    },
                ],
            },
        )

    items, _ = await ad.ThreatFoxSource(auth_key="test-only-auth-key", transport=mock(tf)).fetch(
        NOW - timedelta(days=1), None
    )
    assert [(i.type, i.key, i.confidence) for i in items] == [("ip", "192.0.2.55", 75)]

    def otx(req: httpx.Request) -> httpx.Response:
        page = int(req.url.params["page"])
        return httpx.Response(
            200,
            json={
                "next": "more" if page == 1 else None,
                "results": [
                    {
                        "id": f"p{page}",
                        "name": "TEST FIXTURE pulse",
                        "tlp": "white",
                        "tags": ["phishing"],
                        "indicators": [
                            {"id": page, "type": "hostname", "indicator": f"login{page}.example"}
                        ],
                    }
                ],
            },
        )

    o = ad.OTXSource(api_key="test-only-api-key", transport=mock(otx))
    items, nxt = await o.fetch(NOW, None)
    assert items[0].key == "login1.example" and items[0].tlp == "tlp:white" and nxt == 2

    sent: list[str] = []

    def epss(req: httpx.Request) -> httpx.Response:
        sent.append(req.url.params["cve"])
        return httpx.Response(
            200,
            json={
                "data": [
                    {"cve": c, "epss": "0.42", "percentile": "0.9", "date": "2026-11-18"}
                    for c in req.url.params["cve"].split(",")
                ]
            },
        )

    scores = await ad.EpssSource(transport=mock(epss)).scores(
        ["CVE-2026-0001", "not-a-cve", "CVE-2026-0002"]
    )
    assert sent == ["CVE-2026-0001,CVE-2026-0002"] and len(scores) == 2  # only CVE ids leave VEXORA


# --------------------------------------------------------------------------- lifecycle + matching

TF_IP = "192.0.2.77"


def threatfox_mock() -> httpx.MockTransport:
    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "id": 9,
                        "ioc": f"{TF_IP}:443",
                        "ioc_type": "ip:port",
                        "malware_printable": "TEST FIXTURE Loader",
                        "threat_type": "botnet_cc",
                        "confidence_level": 90,
                        "tags": ["test"],
                        "first_seen": NOW.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    }
                ],
            },
        )

    return mock(h)


async def test_ti_source_lifecycle_matching_and_triage(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: ad.ThreatFoxSource(auth_key="x" * 10, transport=threatfox_mock()),
    )
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [*a.entities, {"type": "ip", "value": TF_IP}]
        run_id = a.orchestration_run_id
        await db.commit()
        await correlation.link_alerts(db, ids)
        await db.commit()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
    ):
        await login(adm, await make_user("administrator"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(aud, await make_user("auditor"))
        kinds = {
            v["product"]
            for v in (
                await adm.get("/api/v1/integrations/vendors", params={"kind": "threat_intel"})
            ).json()
        }
        assert kinds == {
            "misp",
            "opencti",
            "threatfox",
            "urlhaus",
            "otx",
            "abuseipdb",
            "virustotal",
            "nvd",
            "kev",
            "epss",
        }
        assert (
            len((await adm.get("/api/v1/integrations/vendors")).json()) == 6
        )  # SIEM list (incl. Graylog) unchanged by TI sources

        r = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": f"TEST ThreatFox {uuid.uuid4().hex[:6]}",
                "vendor": "abusech",
                "product": "threatfox",
                "config": {},
                "credentials": {"auth_key": "SuperSecret-Test-123"},
                "sync_interval_seconds": 3600,
            },
        )
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        assert r.json()["kind"] == "threat_intel" and "SuperSecret" not in r.text
        assert (await adm.post(f"/api/v1/integrations/connectors/{cid}/test")).json()["ok"] is True
        listed = (
            await adm.get("/api/v1/integrations/connectors", params={"kind": "threat_intel"})
        ).json()
        assert cid in [x["id"] for x in listed]
        assert cid not in [
            x["id"]
            for x in (
                await adm.get("/api/v1/integrations/connectors", params={"kind": "siem"})
            ).json()
        ]

        async with get_sessionmaker()() as db:
            job = await integrations.sync(db, await db.get(Connector, uuid.UUID(cid)))
            assert job.status == "succeeded" and job.inserted == 1, job.error
            job2 = await integrations.sync(db, await db.get(Connector, uuid.UUID(cid)))
            assert job2.inserted == 0 and job2.duplicates == 1
            ind = (
                await db.scalars(select(Indicator).where(Indicator.connector_id == uuid.UUID(cid)))
            ).one()
            assert ind.key == TF_IP and ind.threat == "TEST FIXTURE Loader · botnet_cc"
        assert (await adm.get(f"/api/v1/integrations/connectors/{cid}")).json()[
            "indicators_total"
        ] == 1

        ctx = (await l1.get(f"/api/v1/alerts/{ids[0]}/context")).json()
        assert [m["indicator"]["value"] for m in ctx["threat_intel"]] == [TF_IP]
        assert ctx["threat_intel"][0]["entity_values"] == [TF_IP]
        assert (await aud.get(f"/api/v1/alerts/{ids[0]}/context")).json()["threat_intel"] is None
        sight = (await l1.get("/api/v1/threat-intel/sightings", params={"page_size": 200})).json()
        assert any(s["entity"]["value"] == TF_IP for s in sight["items"])
        stats = (await l1.get("/api/v1/threat-intel/stats")).json()
        assert stats["by_type"]["ip"] >= 1 and stats["sighted_entities"] >= 1
        found = (await l1.get("/api/v1/threat-intel/indicators", params={"q": "loader"})).json()
        assert found["total"] >= 1
        assert (await aud.get("/api/v1/threat-intel/indicators")).status_code == 403

        # Triage escalates on a TI match even without an AI provider.
        ctx_step = ag.StepContext(
            ag.AGENT_INDEX["triage_analyst"],
            "alert_triage",
            {"signals": [], "entities": []},
            {"priority": "P4"},
            {},
            run_id=run_id,
            step_seq=1,
        )
        out = await reasoning.triage_handler(ctx_step)
        assert out["assessment"] == "needs_investigation" and out["threat_intel_matches"]
        assert any(TF_IP in e["description"] for e in out["evidence"])
        async with get_sessionmaker()() as db:
            c = await db.get(Connector, uuid.UUID(cid))
            c.enabled = True
            await db.commit()
            await ag.refresh_dependencies(db)
        try:
            ti = await reasoning.threat_intel_handler(
                ag.StepContext(
                    ag.AGENT_INDEX["threat_intel_analyst"],
                    "ioc_analysis",
                    {"entities": []},
                    {},
                    {},
                    run_id=run_id,
                    step_seq=2,
                )
            )
            assert ti["assessment"] == "known_malicious_indicators"
        finally:
            async with get_sessionmaker()() as db:
                await db.delete(await db.get(Connector, uuid.UUID(cid)))
                await db.commit()
                await ag.refresh_dependencies(db)


# --------------------------------------------------------------------------- vulnerabilities


def vuln_doc(i: int, cve: str, sev: str, score: float) -> dict[str, Any]:
    return {
        "_index": "wazuh-states-vulnerabilities-test",
        "_id": f"V{i}",
        "sort": [i, f"V{i}"],
        "_source": {
            "agent": {"id": "001", "name": "test-vuln-host"},
            "host": {"os": {"full": "Ubuntu 24.04"}},
            "package": {"name": f"pkg{i}", "version": "1.0", "type": "deb"},
            "vulnerability": {
                "id": cve,
                "severity": sev,
                "score": {"base": score, "version": "3.1"},
                "description": "TEST FIXTURE vulnerability",
                "detected_at": "2026-11-18T00:00:00Z",
            },
        },
    }


async def test_vulnerability_snapshot_resolution_and_priority(app) -> None:  # type: ignore[no-untyped-def]
    docs = [
        vuln_doc(1, "CVE-2099-0001", "Critical", 9.8),
        vuln_doc(2, "CVE-2099-0002", "Medium", 5.0),
    ]
    state = {"docs": docs}

    def h(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        hits = state["docs"]
        if "search_after" in body:
            hits = [d for d in hits if d["sort"][0] > body["search_after"][0]]
        return httpx.Response(200, json={"hits": {"hits": hits[: body["size"]]}})

    async with get_sessionmaker()() as db:
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST vuln {uuid.uuid4().hex[:6]}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        db.add(CveIntel(cve="CVE-2099-0002", kev=True, epss=0.02))
        await db.commit()
        from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

        a = WazuhIndexerConnector(
            url="https://idx.test.invalid:9200", username="u", password="p", transport=mock(h)
        )
        r1 = await vulns.import_snapshot(db, c, a, "wazuh-states-vulnerabilities-*")
        assert r1 == {"findings_seen": 2, "resolved": 0, "complete": True, "pages": 1}
        state["docs"] = docs[:1]  # CVE-2099-0002 patched
        r2 = await vulns.import_snapshot(db, c, a, "wazuh-states-vulnerabilities-*")
        assert r2["resolved"] == 1
        rows = {
            f.cve: f
            for f in (
                await db.scalars(
                    select(VulnerabilityFinding).where(VulnerabilityFinding.connector_id == c.id)
                )
            ).all()
        }
        assert (
            rows["CVE-2099-0001"].status == "active"
            and rows["CVE-2099-0001"].severity == "critical"
        )
        assert rows["CVE-2099-0002"].status == "resolved" and rows["CVE-2099-0002"].resolved_at
        state["docs"] = docs  # back again → reactivated
        await vulns.import_snapshot(db, c, a, "wazuh-states-vulnerabilities-*")
        await a.aclose()
    assert vulns.priority(kev=True, epss=None, cvss=1.0) == "urgent"
    assert vulns.priority(kev=False, epss=0.2, cvss=None) == "high"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as l1:
        await login(l1, await make_user("soc_analyst_l1"))
        cves = (await l1.get("/api/v1/vulnerabilities/cves", params={"q": "CVE-2099"})).json()
        by = {x["cve"]: x for x in cves["items"]}
        assert by["CVE-2099-0002"]["priority"] == "urgent" and by["CVE-2099-0002"]["kev"] is True
        assert by["CVE-2099-0001"]["priority"] == "high" and by["CVE-2099-0001"]["cvss"] == 9.8
        assert [x["cve"] for x in cves["items"]][:1] == ["CVE-2099-0002"]  # KEV first
        kev = (
            await l1.get("/api/v1/vulnerabilities/cves", params={"kev_only": True, "q": "CVE-2099"})
        ).json()
        assert [x["cve"] for x in kev["items"]] == ["CVE-2099-0002"]
        st = (await l1.get("/api/v1/vulnerabilities/stats")).json()
        assert st["active_findings"] >= 2 and st["kev_cves"] >= 1
        assets = (await l1.get("/api/v1/vulnerabilities/assets")).json()
        assert any(x["asset"] == "test-vuln-host" and x["kev"] == 1 for x in assets["items"])
        f = (
            await l1.get("/api/v1/vulnerabilities/findings", params={"cve": "cve-2099-0001"})
        ).json()
        assert f["items"][0]["package_name"] == "pkg1"


# --------------------------------------------------------------------------- hunting


async def test_hunting_runs_read_only_queries_and_records_them(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    bodies: list[dict] = []

    def h(req: httpx.Request) -> httpx.Response:
        assert req.url.path.endswith("/_search") and req.method == "POST"
        bodies.append(json.loads(req.content))
        return httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_index": "wazuh-alerts-x",
                            "_id": f"H{i}",
                            "_source": {
                                "timestamp": "2026-11-18T10:00:00.000+0000",
                                "rule": {
                                    "id": "5710",
                                    "level": 5,
                                    "description": "TEST FIXTURE sshd invalid user",
                                },
                                "agent": {"name": "test-host"},
                                "full_log": "Invalid user test from 198.51.100.9",
                            },
                        }
                        for i in range(3)
                    ]
                }
            },
        )

    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200", username="u", password="p", transport=mock(h)
        ),
    )
    async with get_sessionmaker()() as db:
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST hunt {uuid.uuid4().hex[:6]}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result = {"ok": True, "checks": []}
        sp = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST splunk {uuid.uuid4().hex[:6]}",
            config=vendors.SplunkConfig(url="https://splunk.test.invalid:8089"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        sp.last_test_result = {"ok": True, "checks": []}
        await db.commit()
        cid, spid = str(c.id), str(sp.id)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as hunter,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(hunter, await make_user("threat_hunter"))
        await login(l1, await make_user("soc_analyst_l1"))
        body = {
            "connector_id": cid,
            "query": "rule.groups:sshd AND data.srcip:198.51.100.*",
            "hours": 48,
            "limit": 2,
        }
        assert (await l1.post("/api/v1/hunting/run", json=body)).status_code == 403
        r = (await hunter.post("/api/v1/hunting/run", json=body)).json()
        assert r["status"] == "succeeded" and r["result_count"] == 2 and r["truncated"] is True
        assert (
            r["rows"][0]["title"] == "TEST FIXTURE sshd invalid user"
            and r["rows"][0]["host"] == "test-host"
        )
        q = bodies[0]["query"]["bool"]
        assert q["must"][0]["query_string"]["allow_leading_wildcard"] is False
        assert "range" in q["filter"][0] and bodies[0]["size"] == 3
        stored = (await hunter.get(f"/api/v1/hunting/runs/{r['id']}")).json()
        assert stored["query"] == body["query"] and len(stored["rows"]) == 2
        # Splunk is supported with read-only SPL: a writing command is refused before sending
        bad = (
            await hunter.post(
                "/api/v1/hunting/run",
                json={**body, "connector_id": spid, "query": "error | outputlookup x.csv"},
            )
        ).json()
        assert bad["status"] == "failed" and "outputlookup" in bad["error"]
        conns = {x["id"]: x for x in (await hunter.get("/api/v1/hunting/connectors")).json()}
        assert conns[cid]["language"] == "lucene" and conns[spid]["language"] == "spl"
        s = await hunter.post(
            "/api/v1/hunting/saved",
            json={"name": "TEST ssh sweep", "connector_id": cid, "query": body["query"]},
        )
        assert s.status_code == 201
        assert any(
            x["name"] == "TEST ssh sweep"
            for x in (await hunter.get("/api/v1/hunting/saved")).json()
        )
        assert (await hunter.delete(f"/api/v1/hunting/saved/{s.json()['id']}")).status_code == 204
        logs = (await hunter.get("/api/v1/hunting/runs")).json()
        assert logs["total"] >= 1
    async with get_sessionmaker()() as db:
        for x in (cid, spid):
            await db.delete(await db.get(Connector, uuid.UUID(x)))
        await db.commit()


def test_parse_time_and_normalize_edge_cases() -> None:
    assert ad.normalize("ip", "2001:db8::1") == ("ip", "2001:db8::1", "2001:db8::1")
    assert ad.normalize("ip", "not-an-ip") is None
    assert ad.normalize("domain", "localhost") is None
    assert ad.normalize("file_hash", "XYZ") is None
    assert ad.parse_time("2026-11-18 10:00:00 UTC") == datetime(2026, 11, 18, 10, tzinfo=UTC)
    assert ad.parse_time("1763460000") is not None
