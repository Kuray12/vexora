"""VEXORA analytics (correlation / anomaly) on every SIEM, and rule fixtures (mocks only)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import SYSTEM, login, make_user
from tests.test_detection_multisiem import KEYWORD, NEGATED, SECURITY
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection import analytics, evaluate, runner
from vexora.threat_intelligence.detection.models import (
    AnalyticBaseline,
    AnalyticRule,
    DetectionHit,
    SigmaLibraryRule,
)

END = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)


# --------------------------------------------------------------------------- fixtures evaluator


def test_evaluator_follows_sigma_semantics() -> None:
    assert evaluate.matches(
        NEGATED, {"Image": r"C:\Windows\System32\WHOAMI.EXE", "CommandLine": "x /priv"}
    )
    assert not evaluate.matches(
        NEGATED,
        {
            "Image": r"C:\a\whoami.exe",
            "CommandLine": "/priv",
            "ParentImage": r"C:\Windows\explorer.exe",
        },
    )
    assert evaluate.matches(KEYWORD, {"message": "httpd: exit signal Segmentation Fault (11)"})
    assert evaluate.matches(SECURITY, {"EventID": "4697", "ServiceName": "evil"})
    assert not evaluate.matches(SECURITY, {"EventID": 4698, "ServiceName": "Evil"})
    res = evaluate.run_tests(
        SECURITY,
        [
            {"name": "fires", "expect": "match", "event": {"EventID": 4697, "ServiceName": "Evil"}},
            {
                "name": "near miss",
                "expect": "no_match",
                "event": {"EventID": 4697, "ServiceName": "Good"},
            },
            {"name": "wrong expectation", "expect": "match", "event": {"EventID": 1}},
        ],
    )
    assert [r["passed"] for r in res] == [True, True, False]
    assert res[2]["actual"] == "no_match"


async def test_evaluate_endpoint_is_stateless(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as l2:
        await login(l2, await make_user("soc_analyst_l2"))
        r = await l2.post(
            "/api/v1/detection/rules/evaluate",
            json={
                "content": SECURITY,
                "tests": [{"expect": "match", "event": {"EventID": 4697, "ServiceName": "Evil"}}],
            },
        )
        assert r.status_code == 200 and r.json()[0]["passed"] is True


# --------------------------------------------------------------------------- aggregation per SIEM


class Lucene:
    """Mock Wazuh/Elastic `_search` with composite aggregations, keyed by event class."""

    def __init__(self, buckets: dict[str, list[dict[str, Any]]]) -> None:
        self.buckets, self.bodies = buckets, []

    def transport(self) -> httpx.MockTransport:
        def h(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content)
            if req.url.path.endswith("/_count"):
                return httpx.Response(200, json={"count": 5})
            if req.url.path == "/_msearch":
                return httpx.Response(200, json={"responses": []})
            self.bodies.append(body)
            q = body["query"]["bool"]["filter"][0]["query_string"]["query"]
            cls = "auth_success" if "success" in q else "auth_failure"
            return httpx.Response(
                200, json={"aggregations": {"g": {"buckets": self.buckets.get(cls, [])}}}
            )

        return httpx.MockTransport(h)


def bucket(
    n: int, tmin: datetime, tmax: datetime, dc: int | None = None, **key: str
) -> dict[str, Any]:
    b: dict[str, Any] = {
        "key": {f"f{i}": v for i, v in enumerate(key.values())},
        "doc_count": n,
        "tmin": {"value": tmin.timestamp() * 1000},
        "tmax": {"value": tmax.timestamp() * 1000},
    }
    if dc is not None:
        b["dc"] = {"value": dc}
    return b


async def test_aggregation_queries_for_each_siem() -> None:
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    lu = Lucene(
        {"auth_failure": [bucket(12, END - timedelta(minutes=8), END, dc=7, ip="203.0.113.9")]}
    )
    a = WazuhIndexerConnector(
        url="https://idx.test.invalid:9200", username="u", password="p", transport=lu.transport()
    )
    cfg = vendors.WazuhConfig(url="https://idx.test.invalid:9200")
    g = await analytics.aggregate(
        "wazuh",
        a,
        cfg,
        "wazuh-alerts-*",
        "auth_failure",
        ["src_ip"],
        "user",
        END - timedelta(minutes=10),
        END,
        10,
    )
    await a.aclose()
    assert g[0].values == {"src_ip": "203.0.113.9"} and g[0].n == 12 and g[0].dc == 7
    body = lu.bodies[0]
    assert body["size"] == 0 and body["aggs"]["g"]["composite"]["sources"] == [
        {"f0": {"terms": {"field": "data.srcip"}}}
    ]
    assert body["aggs"]["g"]["aggs"]["dc"] == {"cardinality": {"field": "data.dstuser"}}
    assert "authentication_failed" in body["query"]["bool"]["filter"][0]["query_string"]["query"]

    class Spl:
        def __init__(self) -> None:
            self.searches: list[str] = []

        async def _export(self, search: str, **kw: Any) -> list[dict[str, Any]]:
            self.searches.append(search)
            return [
                {
                    "src": "198.51.100.4",
                    "n": "11",
                    "dc": "6",
                    "tmin": "1795000000",
                    "tmax": "1795000300",
                }
            ]

    s = Spl()
    g = await analytics.aggregate(
        "splunk",
        s,
        vendors.SplunkConfig(url="https://s.test.invalid:8089"),
        "",
        "auth_failure",
        ["src_ip"],
        "user",
        END - timedelta(minutes=15),
        END,
        5,
    )
    assert g[0].values == {"src_ip": "198.51.100.4"} and g[0].dc == 6
    assert "tag=authentication action=failure | stats count AS n dc(user) AS dc" in s.searches[0]
    assert "by src | where n>=5 | head 500" in s.searches[0]

    class Kql:
        def __init__(self) -> None:
            self.q: list[tuple[str, dict[str, Any]]] = []

        async def query(self, kql: str, **kw: Any) -> list[dict[str, Any]]:
            self.q.append((kql, kw))
            return [
                {
                    "TargetUsername": "eve",
                    "SrcIpAddr": "10.1.1.1",
                    "n": 3,
                    "tmin": END.isoformat(),
                    "tmax": END.isoformat(),
                }
            ]

    k = Kql()
    g = await analytics.aggregate(
        "sentinel",
        k,
        None,
        "",
        "auth_success",
        ["user", "src_ip"],
        None,
        END - timedelta(hours=1),
        END,
        1,
    )
    assert g[0].values == {"user": "eve", "src_ip": "10.1.1.1"}
    assert k.q[0][0].startswith(
        'imAuthentication | where EventResult == "Success" | summarize n=count()'
    )
    assert "by TargetUsername, SrcIpAddr" in k.q[0][0] and "timespan" in k.q[0][1]

    seen: list[str] = []

    def qr(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            from urllib.parse import parse_qs

            seen.append(parse_qs(req.url.query.decode())["query_expression"][0])
            return httpx.Response(201, json={"search_id": "a1"})
        if req.url.path.endswith("/results"):
            return httpx.Response(
                200,
                json={
                    "events": [{"g0": "bob", "n": 16, "tmin": 1795000000000, "tmax": 1795000100000}]
                },
            )
        if req.method == "GET":
            return httpx.Response(200, json={"status": "COMPLETED"})
        return httpx.Response(202, json={})

    from vexora.integrations.connectors.qradar import QRadarConnector

    qa = QRadarConnector(
        url="https://qr.test.invalid", token="t" * 20, transport=httpx.MockTransport(qr)
    )
    g = await analytics.aggregate(
        "qradar", qa, None, "", "auth_failure", ["user"], None, END - timedelta(minutes=10), END, 15
    )
    await qa.aclose()
    assert g[0].values == {"user": "bob"} and g[0].n == 16
    assert (
        seen[0].startswith("SELECT username AS g0, COUNT(*) AS n")
        and "HIGHLEVELCATEGORY(category) = 3000" in seen[0]
    )
    assert "GROUP BY username HAVING n >= 15" in seen[0]


# --------------------------------------------------------------------------- runner end-to-end


async def _setup(db: Any, tag: str) -> tuple[Connector, list[Any]]:
    await analytics.sync_pack(db)
    others = (
        await db.scalars(
            select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
        )
    ).all()
    for o in others:
        o.enabled = False
    await db.execute(update(SigmaLibraryRule).values(enabled=False))
    await db.execute(update(AnalyticRule).values(enabled=False))
    c = await integrations.create(
        db,
        SYSTEM,
        name=f"TEST analytics {tag}",
        config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
        credentials=vendors.UserPassword(username="u", password="p"),
        sync_interval_seconds=60,
    )
    c.last_test_result, c.enabled = {"ok": True}, True
    await db.commit()
    return c, others


async def test_correlations_raise_suppressed_alerts_with_guidance(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    tag = uuid.uuid4().hex[:6]
    ip = f"203.0.113.{int(tag[:2], 16) % 200 + 20}"
    now = datetime.now(UTC)
    lu = Lucene(
        {
            "auth_failure": [
                bucket(12, now - timedelta(minutes=9), now - timedelta(minutes=3), dc=6, ip=ip)
            ],
            "auth_success": [
                bucket(1, now - timedelta(minutes=2), now - timedelta(minutes=2), ip=ip)
            ],
        }
    )
    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200",
            username="u",
            password="p",
            transport=lu.transport(),
        ),
    )
    async with get_sessionmaker()() as db:
        c, others = await _setup(db, tag)
        keys = [
            "vx-auth-bruteforce-source",
            "vx-auth-password-spray",
            "vx-auth-success-after-failures",
        ]
        await db.execute(
            update(AnalyticRule).where(AnalyticRule.key.in_(keys)).values(enabled=True)
        )
        await db.commit()
        out = await runner.run_connector(db, c)
        assert out["alerts"] == 3, out
        alerts = (await db.scalars(select(Alert).where(Alert.connector_id == c.id))).all()
        by_rule = {a.rule_id: a for a in alerts}
        sa = by_rule["vexora:vx-auth-success-after-failures"]
        assert sa.severity == "critical" and {"type": "ip", "value": ip} in sa.entities
        meta = sa.raw["_vexora_analytic"]
        assert meta["failures"] == 12 and meta["successes"] == 1 and meta["guidance"]
        spray = by_rule["vexora:vx-auth-password-spray"].raw["_vexora_analytic"]
        assert spray["distinct"] == 6 and spray["field"] == "user"
        # second cycle inside the suppression window: no duplicates
        out2 = await runner.run_connector(db, c)
        assert out2["alerts"] == 0
        assert len((await db.scalars(select(Alert).where(Alert.connector_id == c.id))).all()) == 3
        await db.execute(update(AnalyticRule).values(enabled=False))
        for o in others:
            await db.execute(update(Connector).where(Connector.id == o.id).values(enabled=True))
        await db.delete(await db.get(Connector, c.id))  # leave no SIEM behind for later tests
        await db.commit()


async def test_anomalies_learn_before_alerting(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    tag = uuid.uuid4().hex[:6]
    now = datetime.now(UTC)
    lu = Lucene(
        {
            "auth_success": [
                bucket(
                    2,
                    now - timedelta(minutes=5),
                    now - timedelta(minutes=4),
                    u=f"eve{tag}",
                    ip="10.9.9.9",
                )
            ],
            "auth_failure": [
                bucket(90, now - timedelta(minutes=50), now - timedelta(minutes=1), h=f"srv-{tag}")
            ],
        }
    )
    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200",
            username="u",
            password="p",
            transport=lu.transport(),
        ),
    )
    async with get_sessionmaker()() as db:
        c, others = await _setup(db, tag)
        keys = ["vx-auth-new-source-for-user", "vx-auth-failure-spike-host"]
        await db.execute(
            update(AnalyticRule).where(AnalyticRule.key.in_(keys)).values(enabled=True)
        )
        await db.commit()
        out = await runner.run_connector(db, c)
        assert out["alerts"] == 0  # learning period
        nov = await db.scalar(
            select(AnalyticRule).where(AnalyticRule.key == "vx-auth-new-source-for-user")
        )
        spk = await db.scalar(
            select(AnalyticRule).where(AnalyticRule.key == "vx-auth-failure-spike-host")
        )
        from vexora.threat_intelligence.detection.models import DetectionRun

        st = await db.get(DetectionRun, ("analytic", nov.id, c.id))
        assert st.last_status == "learning" and "learning until" in st.last_error
        # pretend learning started 8 days ago; the pair seen during learning is known
        await db.execute(
            update(AnalyticBaseline)
            .where(AnalyticBaseline.connector_id == c.id, AnalyticBaseline.kind == "meta")
            .values(first_seen=now - timedelta(days=8))
        )
        # a quiet baseline for the host: 2 failures/hour
        for h in range(1, 48):
            hour = (now - timedelta(hours=h)).replace(minute=0, second=0, microsecond=0)
            db.add(
                AnalyticBaseline(
                    rule_id=spk.id,
                    connector_id=c.id,
                    kind="hour",
                    key=f"host=srv-{tag}@{hour.isoformat()}",
                    count=2,
                    first_seen=hour,
                    last_seen=hour,
                )
            )
        await db.commit()
        lu.buckets["auth_success"].append(
            bucket(
                1,
                now - timedelta(minutes=2),
                now - timedelta(minutes=2),
                u=f"eve{tag}",
                ip="198.51.100.77",
            )
        )
        out = await runner.run_connector(db, c)
        alerts = (await db.scalars(select(Alert).where(Alert.connector_id == c.id))).all()
        titles = sorted(a.title for a in alerts)
        assert any("new source" in t and "198.51.100.77" in t for t in titles), titles
        assert not any("10.9.9.9" in t for t in titles)  # known during learning
        spike = next(a for a in alerts if a.rule_id == "vexora:vx-auth-failure-spike-host")
        assert spike.raw["_vexora_analytic"]["count_last_hour"] == 90
        await db.execute(update(AnalyticRule).values(enabled=False))
        for o in others:
            await db.execute(update(Connector).where(Connector.id == o.id).values(enabled=True))
        await db.delete(await db.get(Connector, c.id))  # leave no SIEM behind for later tests
        await db.commit()


async def test_analytics_api_tuning_and_rbac(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await analytics.sync_pack(db)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(l1, await make_user("soc_analyst_l1"))
        assert (await l1.get("/api/v1/detection/analytics")).status_code == 403
        rows = {r["key"]: r for r in (await l2.get("/api/v1/detection/analytics")).json()}
        assert len(rows) == len(analytics.PACK) + len(analytics.NOISE_PACK)
        bf = rows["vx-auth-bruteforce-source"]
        assert (
            bf["params"] == {"threshold": 10, "timespan_minutes": 10} and bf["author"] == "VEXORA"
        )
        assert set(bf["mapping"]) == {"wazuh", "elastic", "splunk", "sentinel", "qradar"}
        assert bf["mapping"]["splunk"]["fields"] == {"src_ip": "src"}
        aid = bf["id"]
        assert (
            await l2.patch(f"/api/v1/detection/analytics/{aid}/params", json={"threshold": 20})
        ).status_code == 403
        r = await eng.patch(f"/api/v1/detection/analytics/{aid}/params", json={"threshold": 1})
        assert r.status_code == 422
        r = await eng.patch(f"/api/v1/detection/analytics/{aid}/params", json={"learning_days": 3})
        assert r.status_code == 422  # not a parameter of this analytic
        r = await eng.patch(
            f"/api/v1/detection/analytics/{aid}/params",
            json={"threshold": 25, "timespan_minutes": 5},
        )
        assert r.json()["params"] == {"threshold": 25, "timespan_minutes": 5}
        async with get_sessionmaker()() as db:  # a pack re-sync keeps tuning
            await analytics.sync_pack(db)
        rows = {x["key"]: x for x in (await l2.get("/api/v1/detection/analytics")).json()}
        assert rows["vx-auth-bruteforce-source"]["params"]["threshold"] == 25
        r = await eng.post(f"/api/v1/detection/analytics/{aid}/reset")
        assert r.json()["params"] == {"threshold": 10, "timespan_minutes": 10}
    _ = DetectionHit
