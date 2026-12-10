"""Native SIEM query languages for hunting and agents: read-only guards and execution."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from vexora.db.base import utcnow
from vexora.integrations.connectors.base import ConnectorError
from vexora.threat_intelligence.hunting import guard, service


@pytest.mark.parametrize(
    "q",
    [
        'sourcetype=linux_secure "Failed password" | stats count by src_ip | sort - count',
        'host=web01 | eval x="a | outputlookup y" | table _time x',  # pipe inside quotes
        "error | where count > 5 | head 10",
    ],
)
def test_spl_allows_reporting(q: str) -> None:
    assert guard.spl(q) == q


@pytest.mark.parametrize(
    ("q", "why"),
    [
        ("| rest /services/server/info", "generating"),
        ("error | outputlookup bad.csv", "outputlookup"),
        ("error | collect index=x", "collect"),
        ("error | sendemail to=a@b.c", "sendemail"),
        ("error | delete", "delete"),
        ('error | map search="search x"', "map"),
        ("error [search index=_internal]", "subsearch"),
        ("`evil_macro` error", "macro"),
        ("index=_audit error", "index"),
        ("error earliest=-30d", "earliest"),
        ("error | script python x", "script"),
        ("error |", "empty"),
    ],
)
def test_spl_blocks_writes_and_escapes(q: str, why: str) -> None:
    with pytest.raises(ConnectorError):
        guard.spl(q)


def test_aql_guard() -> None:
    q = "SELECT sourceip, COUNT(*) FROM events WHERE username = 'last stop' GROUP BY sourceip"
    assert guard.aql(q, limit=21, minutes=60).endswith("LIMIT 21 LAST 60 MINUTES")
    for bad in (
        "DELETE FROM events",
        "SELECT * FROM events LAST 30 DAYS",
        "SELECT * FROM events LIMIT 5000",
        "SELECT * FROM events; SELECT * FROM flows",
        "SELECT * FROM assets",
        "SELECT * FROM events START '2020-01-01 00:00' STOP '2020-02-01 00:00'",
    ):
        with pytest.raises(ConnectorError):
            guard.aql(bad, limit=21, minutes=60)


class FakeSplunk:
    index = "main"

    def __init__(self) -> None:
        self.searches: list[str] = []

    async def _export(self, search: str, **kw: Any) -> list[dict[str, Any]]:
        self.searches.append(search)
        return [
            {
                "_time": "2026-11-24T01:00:00",
                "host": "web01",
                "sourcetype": "linux_secure",
                "_cd": "1:2",
                "_bkt": "main~1",
                "count": "7",
            }
        ]


class FakeQRadar:
    def __init__(self) -> None:
        self.aql: list[str] = []

    def error(self, r: httpx.Response) -> str:
        return f"HTTP {r.status_code}"

    async def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "POST":
            self.aql.append(kw["params"]["query_expression"])
            return httpx.Response(201, json={"search_id": "s1"})
        if path.endswith("/results"):
            return httpx.Response(200, json={"events": [{"sourceip": "10.0.0.5", "starttime": 1}]})
        if method == "DELETE":
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"status": "COMPLETED"})


async def test_run_spl_and_aql_with_window() -> None:
    end = utcnow()
    start = end - timedelta(hours=2)
    sp = FakeSplunk()
    rows, _, _ = await service.run(
        sp,
        SimpleNamespace(kind="siem", vendor="splunk"),
        None,
        query='"Failed password" | stats count by host',
        start=start,
        end=end,
        limit=20,
        index=None,
    )
    assert rows[0]["host"] == "web01"
    s = sp.searches[0]
    assert s.startswith("search index=main earliest=") and s.endswith("| head 21")
    qr = FakeQRadar()
    rows, _, _ = await service.run(
        qr,
        SimpleNamespace(kind="siem", vendor="qradar"),
        None,
        query="SELECT sourceip FROM events WHERE username = 'admin'",
        start=start,
        end=end,
        limit=20,
        index=None,
    )
    assert rows[0]["host"] == "10.0.0.5"
    assert qr.aql[0].endswith("LIMIT 21 LAST 120 MINUTES")
    with pytest.raises(ConnectorError):
        await service.run(
            sp,
            SimpleNamespace(kind="siem", vendor="splunk"),
            None,
            query="x | outputlookup y",
            start=start,
            end=end,
            limit=20,
            index=None,
        )
    assert len(sp.searches) == 1  # nothing was sent to Splunk


async def test_agent_tool_requires_known_connector() -> None:
    from vexora.ai_intelligence.skills.tools import TOOLS, Context, ToolError
    from vexora.db.session import get_sessionmaker

    t = TOOLS["siem.query"]
    assert t.permission == "threat_hunting.execute" and t.siem
    async with get_sessionmaker()() as db:
        ctx = Context(
            db=db,
            permissions=frozenset({t.permission}),
            actor=None,
            user_id=None,
            ai_available=False,
        )
        with pytest.raises(ToolError, match="unknown SIEM connector"):
            await t.run(ctx, connector="no-such-siem", query="x", hours=1)
        with pytest.raises(ToolError, match="hours"):
            await t.run(ctx, connector="x", query="x", hours=99)
