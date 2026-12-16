"""Multi-SIEM adapters: Splunk ES, IBM QRadar, Microsoft Sentinel, Elastic Security.

Every vendor response below is a SYNTHETIC TEST FIXTURE served by an
in-process mock (httpx.MockTransport) shaped after the vendor's documented
API. None of these adapters has been validated against a real instance yet.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import select

from tests.conftest import SYSTEM, login, make_user
from tests.test_integrations import (  # noqa: F401
    FAKE_CERT,
    _stub_probe_for_fixture_hosts,
    local_tls_server,
)
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import common, service, vendors
from vexora.integrations.connectors.elastic import ElasticSecurityConnector
from vexora.integrations.connectors.models import Connector
from vexora.integrations.connectors.qradar import QRadarConnector, severity_from_magnitude
from vexora.integrations.connectors.sentinel import SentinelConnector
from vexora.integrations.connectors.splunk import SplunkConnector
from vexora.soc_operations.alerts.models import Alert

NOW = datetime.now(UTC)
NOW_MS = int(NOW.timestamp() * 1000)
GUID_T, GUID_C, GUID_W = (
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "33333333-3333-3333-3333-333333333333",
)


def mock(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


# --------------------------------------------------------------------------- Splunk


def splunk_rows() -> list[dict[str, Any]]:
    return [
        {
            "_time": f"2026-11-18T10:00:0{i}.000+07:00",
            "_bkt": "notable~1~X",
            "_cd": f"1:{i}",
            "event_id": f"TEST-NOTABLE-{i}",
            "search_name": "TEST FIXTURE - Access - Brute Force Access Behavior Detected - Rule",
            "rule_title": f"TEST FIXTURE brute force {i}",
            "urgency": ["critical", "low", "informational"][i],
            "security_domain": "access",
            "src": "198.51.100.7",
            "dest": "test-host-01",
            "user": "administrator",
            "host": "test-search-head",
            "annotations.mitre_attack.mitre_tactic": ["credential-access"],
            "annotations.mitre_attack.mitre_technique_id": ["T1110", "T1110.001"],
        }
        for i in range(3)
    ]


class FakeSplunk:
    def __init__(self, *, status_info: int = 200) -> None:
        self.rows = splunk_rows()
        self.status_info = status_info
        self.searches: list[dict[str, list[str]]] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        if "authorization" not in req.headers:
            return httpx.Response(401)
        p = req.url.path
        if p == "/services/server/info":
            if self.status_info != 200:
                return httpx.Response(
                    self.status_info, json={"messages": [{"type": "WARN", "text": "nope"}]}
                )
            return httpx.Response(
                200, json={"entry": [{"content": {"version": "9.3.0", "serverName": "test-sh"}}]}
            )
        if p == "/services/authentication/current-context":
            return httpx.Response(
                200, json={"entry": [{"content": {"username": "vexora", "roles": ["vexora_read"]}}]}
            )
        if p == "/services/search/jobs/export":
            lines = [json.dumps({"preview": False, "result": {"count": "3"}})]
            return httpx.Response(200, text="\n".join(lines))
        if p == "/services/search/jobs" and req.method == "POST":
            self.searches.append(parse_qs(req.content.decode()))
            return httpx.Response(201, json={"sid": "1700000000.42"})
        if p == "/services/search/jobs/1700000000.42/results":
            off, cnt = int(req.url.params["offset"]), int(req.url.params["count"])
            return httpx.Response(200, json={"results": self.rows[off : off + cnt]})
        return httpx.Response(404)


def splunk(fake: FakeSplunk) -> SplunkConnector:
    return SplunkConnector(
        url="https://splunk.test.invalid:8089",
        username="vexora",
        password="test-only-password",
        transport=mock(fake.handler),
    )


async def test_splunk_test_and_paging() -> None:
    fake = FakeSplunk()
    r = await splunk(fake).test_connection()
    assert r.ok and r.version == "9.3.0", r.checks
    assert [c.key for c in r.checks] == ["reachable", "tls", "auth", "identity", "read"]
    bad = await splunk(FakeSplunk(status_info=401)).test_connection()
    assert not bad.ok and bad.checks[-1].key == "auth"

    a = splunk(fake)
    p1 = await a.fetch_page(NOW_MS - 3_600_000, None, 2)
    assert len(p1.events) == 2 and p1.next_token == {"sid": "1700000000.42", "offset": 2}
    assert fake.searches[0]["search"] == ["search index=notable | sort 0 _time"]
    assert fake.searches[0]["exec_mode"] == ["blocking"]
    p2 = await a.fetch_page(0, p1.next_token, 2)
    assert len(p2.events) == 1 and p2.next_token is None
    assert len(fake.searches) == 1  # the job is created once per sync


def test_splunk_normalize() -> None:
    a = SplunkConnector(url="https://s.invalid:8089", username="u", password="p")
    fake = FakeSplunk()
    ev = common.RawEvent("notable/TEST-NOTABLE-0", "ref", fake.rows[0], [], None)
    al = a.normalize(ev)
    assert al.severity == "critical" and al.source_severity == "urgency critical"
    assert al.title == "TEST FIXTURE brute force 0"
    assert al.category == "authentication"
    assert set(al.signals) >= {"brute_force", "credential_access", "privileged_account"}
    assert al.mitre_techniques == ["T1110", "T1110.001"]
    assert al.asset == "test-host-01"  # never the search head (`host`)
    assert {"type": "ip", "value": "198.51.100.7"} in al.entities
    assert al.event_time == datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
    with pytest.raises(ValueError, match="index"):
        SplunkConnector(
            url="https://s.invalid", username="u", password="p", index="notable | delete"
        )


# --------------------------------------------------------------------------- QRadar


def offenses() -> list[dict[str, Any]]:
    return [
        {
            "id": 100 + i,
            "description": f"TEST FIXTURE Multiple Login Failures {i}\n",
            "magnitude": [9, 5, 1][i],
            "start_time": NOW_MS - 600_000 + i * 1000,
            "offense_type": 3 if i == 0 else 0,
            "offense_source": "test-user" if i == 0 else "198.51.100.9",
            "categories": ["Brute Force Login", "Authentication"]
            if i == 0
            else ["Suspicious Activity"],
            "status": "OPEN",
        }
        for i in range(3)
    ]


class FakeQRadar:
    def __init__(self, *, offense_status: int = 200) -> None:
        self.rows = offenses()
        self.offense_status = offense_status
        self.queries: list[httpx.Request] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.headers.get("sec") != "test-only-token":
            return httpx.Response(401, json={"message": "Invalid token"})
        p = req.url.path
        if p == "/api/system/about":
            return httpx.Response(200, json={"external_version": "7.5.0"})
        if p == "/api/siem/offense_types":
            return httpx.Response(
                200,
                json=[
                    {"id": 0, "name": "Source IP", "property_name": "sourceIP"},
                    {"id": 3, "name": "Username", "property_name": "userName"},
                    {"id": 2, "name": "Event Name", "property_name": "qid"},
                ],
            )
        if p == "/api/siem/offenses":
            if self.offense_status != 200:
                return httpx.Response(self.offense_status, json={"message": "forbidden"})
            self.queries.append(req)
            lo, hi = (int(x) for x in req.headers["range"].removeprefix("items=").split("-"))
            rows = self.rows[lo : hi + 1]
            return httpx.Response(
                206, json=rows, headers={"Content-Range": f"items {lo}-{hi}/{len(self.rows)}"}
            )
        return httpx.Response(404)


def qradar(fake: FakeQRadar, token: str = "test-only-token") -> QRadarConnector:
    return QRadarConnector(
        url="https://qradar.test.invalid", token=token, transport=mock(fake.handler)
    )


async def test_qradar_test_paging_and_typed_entities() -> None:
    fake = FakeQRadar()
    r = await qradar(fake).test_connection()
    assert r.ok and r.version == "7.5.0" and "3 offenses" in r.checks[-1].detail
    assert not (await qradar(fake, token="wrong-token-x").test_connection()).ok
    no_read = await qradar(FakeQRadar(offense_status=403)).test_connection()
    assert not no_read.ok and no_read.checks[-1].key == "read"

    fake.queries.clear()
    a = qradar(fake)
    p1 = await a.fetch_page(NOW_MS - 3_600_000, None, 2)
    assert [e.source_event_id for e in p1.events] == [
        "offense/100",
        "offense/101",
    ] and p1.next_token == 2
    q = fake.queries[0].url.params
    assert q["filter"] == f"start_time >= {NOW_MS - 3_600_000}" and q["sort"] == "+start_time"
    p2 = await a.fetch_page(NOW_MS - 3_600_000, p1.next_token, 2)
    assert len(p2.events) == 1 and p2.next_token is None

    first = a.normalize(p1.events[0])
    assert first.severity == "critical" and first.source_level == 9
    assert first.title == "TEST FIXTURE Multiple Login Failures 0"
    assert first.category == "authentication" and "brute_force" in first.signals
    assert first.entities == [{"type": "user", "value": "test-user"}]
    second = a.normalize(p1.events[1])
    assert second.entities == [{"type": "ip", "value": "198.51.100.9"}]


def test_qradar_unresolved_offense_type_is_not_guessed() -> None:
    a = QRadarConnector(url="https://q.invalid", token="test-only-token")  # types never loaded
    ev = common.RawEvent("offense/1", "r", offenses()[0], [], NOW_MS)
    assert a.normalize(ev).entities == []
    assert [severity_from_magnitude(m) for m in (10, 7, 4, 2, 1, None)] == [
        "critical",
        "high",
        "medium",
        "low",
        "informational",
        "medium",
    ]


# --------------------------------------------------------------------------- Sentinel


def sentinel_rows() -> list[list[Any]]:
    ents = json.dumps(
        [
            {"$id": "1", "Type": "account", "Name": "administrator", "UPNSuffix": "test.invalid"},
            {"$id": "2", "Type": "host", "HostName": "test-host-02"},
            {"$id": "3", "Type": "ip", "Address": "198.51.100.11"},
        ]
    )
    return [
        [
            f"2026-11-18T03:00:0{i}.1234567Z",
            f"TEST-ALERT-{i}",
            f"TEST FIXTURE Sentinel alert {i}",
            ["High", "Medium", "Informational"][i],
            "Azure Sentinel",
            "LateralMovement, CredentialAccess",
            "T1021, T1003",
            ents,
            "test-host-02",
            "2026-11-18T02:59:00Z",
        ]
        for i in range(3)
    ]


COLUMNS = [
    "TimeGenerated",
    "SystemAlertId",
    "AlertName",
    "AlertSeverity",
    "ProductName",
    "Tactics",
    "Techniques",
    "Entities",
    "CompromisedEntity",
    "StartTime",
]


class FakeAzure:
    def __init__(self, *, query_status: int = 200) -> None:
        self.query_status = query_status
        self.queries: list[str] = []
        self.token_calls = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.microsoftonline.com":
            form = parse_qs(req.content.decode())
            self.token_calls += 1
            assert req.url.path == f"/{GUID_T}/oauth2/v2.0/token"
            assert form["scope"] == ["https://api.loganalytics.io/.default"]
            if form["client_secret"] != ["test-only-secret"]:
                return httpx.Response(
                    401,
                    json={
                        "error": "invalid_client",
                        "error_description": "AADSTS7000215: Invalid client secret.",
                    },
                )
            return httpx.Response(200, json={"access_token": "test-token", "expires_in": 3600})
        if req.url.host == "api.loganalytics.azure.com":
            assert req.url.path == f"/v1/workspaces/{GUID_W}/query"
            assert req.headers["authorization"] == "Bearer test-token"
            if self.query_status != 200:
                return httpx.Response(self.query_status, json={"error": {"message": "denied"}})
            q = json.loads(req.content)["query"]
            self.queries.append(q)
            if q.endswith("| count"):
                return httpx.Response(
                    200, json={"tables": [{"columns": [{"name": "Count"}], "rows": [[3]]}]}
                )
            rows = sentinel_rows()
            if "SystemAlertId > 'TEST-ALERT-1'" in q:
                rows = rows[2:]
            take = int(q.rsplit("take ", 1)[1])
            return httpx.Response(
                200,
                json={
                    "tables": [
                        {
                            "name": "PrimaryResult",
                            "columns": [{"name": c} for c in COLUMNS],
                            "rows": rows[:take],
                        }
                    ]
                },
            )
        return httpx.Response(404)


def sentinel(fake: FakeAzure, secret: str = "test-only-secret") -> SentinelConnector:
    return SentinelConnector(
        tenant_id=GUID_T,
        client_id=GUID_C,
        client_secret=secret,
        workspace_id=GUID_W,
        transport=mock(fake.handler),
    )


async def test_sentinel_auth_query_and_keyset_paging() -> None:
    fake = FakeAzure()
    r = await sentinel(fake).test_connection()
    assert r.ok and "3 alerts" in r.checks[-1].detail
    bad = await sentinel(fake, "wrong-secret-x").test_connection()
    assert not bad.ok and "AADSTS7000215" in bad.checks[-1].detail
    denied = await sentinel(FakeAzure(query_status=403)).test_connection()
    assert not denied.ok and "Log Analytics Reader" in denied.checks[-1].detail

    a = sentinel(fake)
    p1 = await a.fetch_page(NOW_MS - 3_600_000, None, 2)
    assert len(p1.events) == 2
    assert p1.next_token == ["2026-11-18T03:00:01.1234567Z", "TEST-ALERT-1"]
    p2 = await a.fetch_page(0, p1.next_token, 2)
    assert [e.source_event_id for e in p2.events] == ["SecurityAlert/TEST-ALERT-2"]
    assert "datetime(2026-11-18T03:00:01.1234567Z)" in fake.queries[-1]
    assert fake.token_calls == 3  # cached token reused across pages

    al = a.normalize(p1.events[0])
    assert al.severity == "high" and al.title == "TEST FIXTURE Sentinel alert 0"
    assert al.mitre_tactics == ["LateralMovement", "CredentialAccess"]
    assert al.category == "lateral_movement"
    assert set(al.signals) >= {"lateral_movement", "credential_access", "privileged_account"}
    assert {"type": "user", "value": "administrator@test.invalid"} in al.entities
    assert al.asset == "test-host-02" and al.event_time == datetime(2026, 11, 18, 2, 59, tzinfo=UTC)


async def test_sentinel_rejects_unsafe_keyset_time() -> None:
    a = sentinel(FakeAzure())
    with pytest.raises(common.ConnectorError):
        await a.fetch_page(0, ["2026-11-18) | union X", "id"], 2)


# --------------------------------------------------------------------------- Elastic


def elastic_hits() -> list[dict[str, Any]]:
    return [
        {
            "_index": ".internal.alerts-security.alerts-default-000001",
            "_id": f"TEST-EL-{i}",
            "sort": [NOW_MS - 60_000 + i, f"TEST-EL-{i}"],
            "_source": {
                "@timestamp": "2026-11-18T03:00:00.000Z",
                "kibana.alert.uuid": f"TEST-EL-{i}",
                "kibana.alert.original_time": "2026-11-18T02:58:00.000Z",
                "kibana.alert.severity": ["critical", "medium"][i],
                "kibana.alert.risk_score": [99, 47][i],
                "kibana.alert.rule.name": f"TEST FIXTURE Elastic rule {i}",
                "kibana.alert.rule.rule_id": "test-rule",
                "kibana.alert.rule.threat": [
                    {
                        "framework": "MITRE ATT&CK",
                        "tactic": {"id": "TA0002", "name": "Execution"},
                        "technique": [{"id": "T1059", "subtechnique": [{"id": "T1059.001"}]}],
                    }
                ],
                "host": {"name": "test-host-03", "ip": ["192.0.2.30"]},
                "user": {"name": "test-user"},
                "process": {
                    "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
                },
            },
        }
        for i in range(2)
    ]


class FakeElastic:
    def __init__(self) -> None:
        self.hits = elastic_hits()
        self.bodies: list[dict[str, Any]] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("authorization", "")
        if auth not in ("ApiKey test-only-key", "Basic dmV4b3JhOnRlc3Qtb25seS1wYXNzd29yZA=="):
            return httpx.Response(401, json={"error": {"reason": "unable to authenticate"}})
        p = req.url.path
        if p == "/":
            return httpx.Response(
                200, json={"cluster_name": "test-es", "version": {"number": "9.2.0"}}
            )
        if p == "/_security/_authenticate":
            return httpx.Response(200, json={"username": "vexora", "roles": ["vexora_alerts_read"]})
        if p.endswith("/_count"):
            return httpx.Response(200, json={"count": 2})
        if p.endswith("/_search"):
            body = json.loads(req.content)
            self.bodies.append(body)
            hits = self.hits
            if "search_after" in body:
                hits = [h for h in hits if h["sort"][0] > body["search_after"][0]]
            return httpx.Response(200, json={"hits": {"hits": hits[: body["size"]]}})
        return httpx.Response(404)


async def test_elastic_api_key_paging_and_normalize() -> None:
    fake = FakeElastic()
    a = ElasticSecurityConnector(
        url="https://es.test.invalid:9200", api_key="test-only-key", transport=mock(fake.handler)
    )
    r = await a.test_connection()
    assert r.ok and r.version == "9.2.0"
    p1 = await a.fetch_page(0, None, 1)
    assert fake.bodies[0]["sort"][1] == {"kibana.alert.uuid": {"order": "asc"}}
    p2 = await a.fetch_page(0, p1.next_token, 1)
    assert [e.source_event_id for e in p1.events + p2.events] == [
        "alert/TEST-EL-0",
        "alert/TEST-EL-1",
    ]
    al = a.normalize(p1.events[0])
    assert al.severity == "critical" and al.source_level == 99
    assert al.mitre_techniques == ["T1059", "T1059.001"] and al.mitre_tactics == ["Execution"]
    assert al.category == "process_execution" and al.asset == "test-host-03"
    assert al.event_time == datetime(2026, 11, 18, 2, 58, tzinfo=UTC)
    basic = ElasticSecurityConnector(
        url="https://es.test.invalid:9200",
        username="vexora",
        password="test-only-password",
        transport=mock(fake.handler),
    )
    assert (await basic.test_connection()).ok


# --------------------------------------------------------------------------- registry + API


def test_vendor_models_validate() -> None:
    with pytest.raises(ValidationError):
        vendors.SentinelConfig(tenant_id="not-a-guid", client_id=GUID_C, workspace_id=GUID_W)
    with pytest.raises(ValidationError):
        vendors.ElasticCredentials(username="only-user")
    with pytest.raises(ValidationError):
        vendors.SplunkConfig(url="https://s.invalid:8089", index="main | delete")
    with pytest.raises(ValidationError):
        vendors.QRadarConfig(url="http://q.invalid")
    assert vendors.QRadarConfig(url="https://q.invalid", api_version="").api_version is None
    keys = [(v.vendor, v.product) for v in vendors.VENDORS]
    assert keys == [
        ("wazuh", "wazuh-indexer"),
        ("splunk", "splunk-es"),
        ("graylog", "graylog"),
        ("qradar", "qradar-siem"),
        ("microsoft", "sentinel"),
        ("elastic", "elastic-security"),
    ]


FAKES: dict[str, tuple[Any, Any]] = {
    "splunk": (FakeSplunk, lambda f: splunk(f)),
    "qradar": (FakeQRadar, lambda f: qradar(f)),
    "microsoft": (FakeAzure, lambda f: sentinel(f)),
    "elastic": (
        FakeElastic,
        lambda f: ElasticSecurityConnector(
            url="https://es.test.invalid:9200", api_key="test-only-key", transport=mock(f.handler)
        ),
    ),
}
BODIES = {
    "splunk": (
        {"url": "https://splunk.test.invalid:8089"},
        {"username": "vexora", "password": "SuperSecret-Test-123"},
    ),
    "qradar": ({"url": "https://qradar.test.invalid"}, {"token": "SuperSecret-Test-123"}),
    "microsoft": (
        {"tenant_id": GUID_T, "client_id": GUID_C, "workspace_id": GUID_W},
        {"client_secret": "SuperSecret-Test-123"},
    ),
    "elastic": ({"url": "https://es.test.invalid:9200"}, {"api_key": "SuperSecret-Test-123"}),
}


@pytest.mark.parametrize("vendor", ["splunk", "qradar", "microsoft", "elastic"])
async def test_vendor_connector_lifecycle_via_api(app, monkeypatch, vendor: str) -> None:  # type: ignore[no-untyped-def]
    fake_cls, make = FAKES[vendor]
    fake = fake_cls()
    monkeypatch.setattr(service, "build_adapter", lambda c, **kw: make(fake))
    cfg, creds = BODIES[vendor]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        listing = (await adm.get("/api/v1/integrations/vendors")).json()
        spec = next(v for v in listing if v["vendor"] == vendor)
        assert spec["validation"].startswith("Not yet validated")
        assert {f["key"] for f in spec["fields"] if f["target"] == "credentials"} >= set(creds) - {
            "api_key"
        }

        bad = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": "TEST bad creds",
                "vendor": vendor,
                "config": cfg,
                "credentials": {"x": "SuperSecret-Test-123"},
            },
        )
        assert bad.status_code == 422 and "SuperSecret-Test-123" not in bad.text

        r = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": f"TEST {vendor} {uuid.uuid4().hex[:6]}",
                "vendor": vendor,
                "config": cfg,
                "credentials": creds,
            },
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert "SuperSecret-Test-123" not in r.text and body["validated"] is False
        pinned = body["config"].get("pinned_sha256")
        assert (pinned == FAKE_CERT.sha256) if vendor != "microsoft" else pinned is None
        cid = body["id"]
        test = (await adm.post(f"/api/v1/integrations/connectors/{cid}/test")).json()
        assert test["ok"] is True, test
        assert (
            await adm.patch(f"/api/v1/integrations/connectors/{cid}", json={"enabled": True})
        ).status_code == 200
        locked = await adm.patch(
            f"/api/v1/integrations/connectors/{cid}", json={"credentials": {"nope": 1}}
        )
        assert locked.status_code == 422
        assert locked.json()["error"]["code"] == "confirm_name_required"
        rotate = await adm.patch(
            f"/api/v1/integrations/connectors/{cid}",
            json={"credentials": {"nope": 1}, "confirm_name": body["name"]},
        )
        assert (
            rotate.status_code == 422
            and rotate.json()["error"]["details"][0]["loc"][0] == "credentials"
        )

        async with get_sessionmaker()() as db:
            job = await service.sync(
                db, await db.get(Connector, uuid.UUID(cid)), adapter=make(fake)
            )
        assert job.status == "succeeded" and job.inserted >= 2, job.error
        async with get_sessionmaker()() as db:
            conn = await db.get(Connector, uuid.UUID(cid))
            assert conn.cursor["max_ms"] > 0 and conn.health == "healthy"
            alerts = (await db.scalars(select(Alert).where(Alert.connector_id == conn.id))).all()
            assert {a.source_vendor for a in alerts} == {vendor}
        if vendor == "microsoft":
            assert (
                await adm.post(f"/api/v1/integrations/connectors/{cid}/retrust")
            ).status_code == 409
        logs = (await adm.get("/api/v1/audit/logs", params={"category": "integrations"})).text
        assert "SuperSecret-Test-123" not in logs
        url = f"/api/v1/integrations/connectors/{cid}"
        name = (await adm.get(url)).json()["name"]
        assert (await adm.delete(url, params={"confirm_name": name})).status_code == 204


# --------------------------------------------------------------------------- test before save


async def test_draft_connection_test_stores_nothing(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    fake = FakeQRadar()
    seen: dict[str, Any] = {}

    def build(spec, cfg, creds, **kw):  # type: ignore[no-untyped-def]
        seen["pin"] = cfg.pinned_sha256
        return qradar(fake)

    monkeypatch.setattr(service, "build_draft_adapter", build)
    body = {
        "vendor": "qradar",
        "config": {"url": "https://qradar.test.invalid"},
        "credentials": {"token": "SuperSecret-Test-123"},
    }
    async with (
        AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm,
        AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as l1,
    ):
        await login(adm, await make_user("administrator"))
        await login(l1, await make_user("soc_analyst_l1"))
        assert (await l1.post("/api/v1/integrations/connector-tests", json=body)).status_code == 403
        async with get_sessionmaker()() as db:
            before = len((await db.scalars(select(Connector.id))).all())
        r = await adm.post("/api/v1/integrations/connector-tests", json=body)
        assert r.status_code == 200, r.text
        out = r.json()
        # The certificate was pinned before the adapter (and its credentials) were used.
        assert out["ok"] is True and seen["pin"] == FAKE_CERT.sha256
        assert out["pinned_sha256"] == FAKE_CERT.sha256 and out["trusted_certificate"]["subject"]
        assert "SuperSecret-Test-123" not in r.text
        async with get_sessionmaker()() as db:
            assert len((await db.scalars(select(Connector.id))).all()) == before
        logs = (await adm.get("/api/v1/audit/logs", params={"category": "integrations"})).text
        assert "connector.test_draft" in logs and "SuperSecret-Test-123" not in logs
        bad = await adm.post(
            "/api/v1/integrations/connector-tests",
            json={**body, "credentials": {"token": "short"}},
        )
        assert (
            bad.status_code == 422 and bad.json()["error"]["details"][0]["loc"][0] == "credentials"
        )


async def test_draft_test_against_real_local_tls_server(local_tls_server) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    """Real TLS + pinning path: the presented certificate is pinned, then the test runs."""
    spec = vendors.get("wazuh")
    out = await service.test_draft(
        SYSTEM,
        spec,
        vendors.WazuhConfig(url=local_tls_server["url"]),
        vendors.UserPassword(username="vexora", password="test-only-password"),
    )
    assert out["pinned_sha256"] == local_tls_server["sha256"]
    assert out["ok"] is True, out["checks"]
    assert any(b"authorization: basic" in r.lower() for r in local_tls_server["received"])
