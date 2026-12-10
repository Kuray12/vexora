"""Detection rules on Splunk, QRadar, Microsoft Sentinel and Elastic (mock APIs only)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from sqlalchemy import select, update

from tests.conftest import SYSTEM
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection import aql, executors, runner, sigma
from vexora.threat_intelligence.detection.models import DetectionHit, DetectionRun, SigmaLibraryRule

SYSMON = """title: Whoami Priv
id: 11111111-1111-4111-8111-111111111111
status: test
author: Jane Analyst
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\whoami.exe'
        CommandLine|contains: '/priv'
    condition: selection
level: high
tags:
    - attack.t1033
"""
SECURITY = """title: Service Install
id: 22222222-2222-4222-8222-222222222222
status: test
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4697
        ServiceName: 'Evil'
    condition: selection
level: high
"""
KEYWORD = """title: Segfault
id: 33333333-3333-4333-8333-333333333333
status: test
logsource:
    product: linux
detection:
    keywords:
        - 'exit signal Segmentation Fault'
    condition: keywords
level: medium
"""
PIPE = """title: Regex rule
id: 44444444-4444-4444-8444-444444444444
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        CommandLine|re: 'a.*b'
    condition: selection
level: low
"""


def test_analyze_compiles_for_every_siem() -> None:
    sup, comp = sigma.analyze(SYSMON)
    assert all(sup[v]["ok"] for v in sigma.VENDORS), sup
    assert "data.win.eventdata.image" in comp["wazuh"] and "process." in comp["elastic"]
    assert "Image=" in comp["splunk"] and "CommandLine=" in comp["splunk"]
    assert (
        '("Process Path" IS NOT NULL AND "Process Path" ILIKE' in comp["qradar"]
        and '"Process CommandLine" ILIKE' in comp["qradar"]
    )
    assert (
        comp["sentinel"].startswith("imProcessCreate")
        and sup["sentinel"]["needs"] == "imProcessCreate"
    )
    assert sup["qradar"]["needs"] == "windows"

    sup, comp = sigma.analyze(KEYWORD)
    assert comp["wazuh"] == '"exit signal Segmentation Fault"'
    assert comp["splunk"] == '"exit signal Segmentation Fault"'
    assert comp["qradar"] == "UTF8(payload) ILIKE '%exit signal Segmentation Fault%'"
    assert not sup["sentinel"]["ok"] and "no table" in sup["sentinel"]["reason"]

    sup, comp = sigma.analyze(SECURITY)
    assert '("Event ID" IS NOT NULL AND "Event ID" = 4697)' in comp["qradar"]
    assert comp["sentinel"].startswith("SecurityEvent")


def test_splunk_safety_and_qradar_mapping_limits() -> None:
    assert sigma.spl_is_plain_search(
        'Image="*\\\\whoami.exe" CommandLine="*|*"'
    )  # pipe inside quotes
    assert not sigma.spl_is_plain_search('Image="x" | outputlookup y')
    assert not sigma.spl_is_plain_search("[search index=x] foo")
    assert not sigma.spl_is_plain_search("`macro` foo")
    sup, _ = sigma.analyze(PIPE)
    if not sup["splunk"]["ok"]:  # regex modifiers compile to `| regex` in SPL
        assert "pipes" in sup["splunk"]["reason"]
    from sigma.rule import SigmaRule

    odd = SECURITY.replace("ServiceName: 'Evil'", "SomeUnknownField: 'x'")
    assert aql.unmapped_fields(SigmaRule.from_yaml(odd)) == ["SomeUnknownField"]
    sup, _ = sigma.analyze(odd)
    assert not sup["qradar"]["ok"] and "SomeUnknownField" in sup["qradar"]["reason"]


class FakeSplunk:
    def __init__(self, rows: list[dict[str, Any]] | Exception) -> None:
        self.rows, self.searches = rows, []

    async def _export(self, search: str, **extra: Any) -> list[dict[str, Any]]:
        self.searches.append((search, extra))
        if isinstance(self.rows, Exception):
            raise self.rows
        return self.rows


async def test_splunk_executor_bounds_and_errors() -> None:
    from vexora.integrations.connectors.base import ConnectorError

    cfg = vendors.SplunkConfig(
        url="https://splunk.test.invalid:8089", detection_index="wineventlog,sysmon"
    )
    end = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)
    start = end - timedelta(minutes=5)
    fake = FakeSplunk(
        [{"_time": "1795000000", "host": "win1", "User": "bob", "_bkt": "b", "_cd": "1:2"}]
    )
    rows = await executors.splunk_run(fake, cfg, 'Image="*\\\\whoami.exe"', start, end)
    search, extra = fake.searches[0]
    assert search == (
        f"search (index=wineventlog OR index=sysmon) earliest={int(start.timestamp())} "
        f'latest={int(end.timestamp())} Image="*\\\\whoami.exe" | head 51'
    )
    assert extra == {"max_time": executors.SPLUNK_MAX_TIME} and rows[0]["host"] == "win1"
    a = executors.canonical("splunk", "splunk-es", rows[0], executors.row_ref("splunk", rows[0]))
    assert (
        a.source_ref == "b:1:2"
        and a.asset == "win1"
        and {"type": "user", "value": "bob"} in a.entities
    )
    with pytest.raises(executors.RuleQueryError):
        await executors.splunk_run(
            FakeSplunk(ConnectorError("search failed: bad")), cfg, "x", start, end
        )
    with pytest.raises(ConnectorError):  # unreachable SIEM is not a rule error
        await executors.splunk_run(
            FakeSplunk(ConnectorError("connection lost: x")), cfg, "x", start, end
        )


async def test_sentinel_executor_uses_timespan() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeSentinel:
        async def query(self, kql: str, **kw: Any) -> list[dict[str, Any]]:
            calls.append((kql, kw))
            if kql.startswith("imMissing"):
                from vexora.integrations.connectors.base import ConnectorError

                raise ConnectorError("query failed: HTTP 400: 'imMissing' could not be resolved")
            if kql.endswith("| take 1 | count"):
                return [{"Count": 1}]
            return [
                {
                    "TimeGenerated": "2026-11-19T09:58:00Z",
                    "Computer": "dc1",
                    "TargetUsername": "eve",
                }
            ]

    end = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)
    rows = await executors.sentinel_run(
        FakeSentinel(), "imProcessCreate | where x", end - timedelta(minutes=5), end
    )
    assert calls[0][1] == {
        "timespan": "2026-11-19T09:55:00+00:00/2026-11-19T10:00:00+00:00",
        "max_rows": 51,
    }
    a = executors.canonical("sentinel", "sentinel", rows[0], executors.row_ref("sentinel", rows[0]))
    assert a.asset == "dc1" and a.event_time.minute == 58 and a.source_ref.startswith("sha1:")
    assert await executors.sentinel_probe(FakeSentinel(), ["imProcessCreate", "imMissing"]) == {
        "imMissing": 0,
        "imProcessCreate": 1,
    }


async def test_qradar_ariel_search_polls_and_cleans_up() -> None:
    log: list[str] = []
    polls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        log.append(f"{req.method} {req.url.path}")
        if req.method == "POST" and req.url.path == "/api/ariel/searches":
            q = parse_qs(req.url.query.decode())["query_expression"][0]
            assert "starttime >" in q and "LAST" in q and "LIMIT 51" in q
            return httpx.Response(201, json={"search_id": "s1"})
        if req.method == "GET" and req.url.path == "/api/ariel/searches/s1":
            polls["n"] += 1
            return httpx.Response(
                200, json={"status": "COMPLETED" if polls["n"] > 1 else "EXECUTE"}
            )
        if req.url.path == "/api/ariel/searches/s1/results":
            assert req.headers["Range"] == "items=0-50"
            return httpx.Response(
                200,
                json={
                    "events": [
                        {
                            "starttime": 1795000000000,
                            "sourceip": "10.0.0.9",
                            "username": "bob",
                            "logsource": "DC1",
                        }
                    ]
                },
            )
        if req.method == "DELETE":
            return httpx.Response(202, json={})
        return httpx.Response(404)

    from vexora.integrations.connectors.qradar import QRadarConnector

    a = QRadarConnector(
        url="https://qradar.test.invalid", token="t" * 20, transport=httpx.MockTransport(h)
    )
    end = datetime(2026, 11, 19, 10, 0, tzinfo=UTC)
    rows = await executors.qradar_run(
        a, "UTF8(payload) ILIKE '%x%'", end - timedelta(minutes=5), end
    )
    await a.aclose()
    assert rows[0]["sourceip"] == "10.0.0.9" and log[-1] == "DELETE /api/ariel/searches/s1"
    al = executors.canonical("qradar", "qradar-siem", rows[0], executors.row_ref("qradar", rows[0]))
    assert (
        al.event_time.year == 2026
        and al.asset == "DC1"
        and {"type": "ip", "value": "10.0.0.9"} in al.entities
    )


async def test_sequential_runner_on_splunk(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    hits = [
        {"_time": "1795000000", "host": f"win-{tag}", "User": "bob", "_bkt": "b", "_cd": f"{tag}:1"}
    ]

    class Splunk(FakeSplunk):
        product = "splunk-es"

        async def aclose(self) -> None:
            pass

    fake = Splunk(hits)

    async def probe(adapter: Any, cfg: Any) -> dict[str, int]:
        return {"windows": 0, "windows_sysmon": 10, "linux_auditd": 0, "any": 10}

    monkeypatch.setattr(executors, "splunk_probe", probe)
    async with get_sessionmaker()() as db:
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST splunk det {tag}",
            config=vendors.SplunkConfig(url="https://splunk.test.invalid:8089"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result = {"ok": True}
        lib = SigmaLibraryRule(
            id=uuid.uuid4(),
            sigma_id=str(uuid.uuid4()),
            title=f"Whoami {tag}",
            path="rules/x.yml",
            content=SYSMON,
            upstream_status="test",
            level="high",
            logsource={},
            techniques=["T1033"],
            tactics=[],
            author="Jane Analyst",
            falsepositives=[],
            references=[],
            release="rT",
            support=sigma.analyze(SYSMON)[0],
            compiled={**sigma.analyze(SYSMON)[1], "_compiler": sigma.COMPILER_VERSION},
            enabled=True,
        )
        others = (
            await db.scalars(select(SigmaLibraryRule).where(SigmaLibraryRule.enabled.is_(True)))
        ).all()
        for o in others:
            o.enabled = False
        db.add(lib)
        await db.commit()
        out = await runner.run_connector(db, c, adapter=fake)
        assert out["rules"] == 1 and out["alerts"] == 1, out
        search = fake.searches[-1][0]
        assert search.startswith("search index=* earliest=") and "| head 51" in search
        hit = (await db.scalars(select(DetectionHit).where(DetectionHit.rule_id == lib.id))).one()
        alert = await db.get(Alert, hit.alert_id)
        assert alert.title == f"Sigma: Whoami {tag}" and alert.asset == f"win-{tag}"
        assert alert.raw["_vexora_sigma"]["author"] == "Jane Analyst" and alert.severity == "high"
        # second run: same event is not duplicated
        await runner.run_connector(db, c, adapter=fake)
        assert (
            len(
                (await db.scalars(select(DetectionHit).where(DetectionHit.rule_id == lib.id))).all()
            )
            == 1
        )
        st = await db.get(DetectionRun, ("library", lib.id, c.id))
        assert st.last_status == "ok"
        # a rule-level error is recorded on the rule; the cycle continues
        from vexora.integrations.connectors.base import ConnectorError

        fake.rows = ConnectorError("search failed: Unknown search command")
        await runner.run_connector(db, c, adapter=fake)
        await db.refresh(st)
        assert st.last_status == "error" and st.consecutive_errors == 1
        await db.execute(
            update(SigmaLibraryRule)
            .where(SigmaLibraryRule.id.in_([o.id for o in others]))
            .values(enabled=True)
        )
        await db.delete(lib)
        await db.delete(await db.get(Connector, c.id))
        await db.commit()


def test_vendor_mapping() -> None:
    c = Connector(kind="siem", vendor="microsoft", product="sentinel")
    assert runner.vendor_of(c) == "sentinel"
    assert runner.vendor_of(Connector(kind="threat_intel", vendor="misp", product="misp")) is None
    cfg = vendors.ElasticConfig(url="https://es.test.invalid:9200")
    assert runner.event_index(Connector(kind="siem", vendor="elastic"), cfg) == cfg.detection_index
    _ = json


NEGATED = SYSMON.replace(
    "    condition: selection",
    "    filter:\n        ParentImage|endswith: 'explorer.exe'\n"
    "    condition: selection and not filter",
)


def test_qradar_negation_keeps_sigma_semantics_for_missing_properties() -> None:
    sup, comp = sigma.analyze(NEGATED)
    assert sup["qradar"]["ok"], sup["qradar"]
    # NOT wraps a two-valued comparison: events without the property still match
    expected = 'NOT ("Parent Process Path" IS NOT NULL AND "Parent Process Path" ILIKE '
    assert expected in comp["qradar"], comp["qradar"]
