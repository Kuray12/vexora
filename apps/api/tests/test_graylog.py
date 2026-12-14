"""Graylog connector (Events API): test, paging with a frozen window, normalisation."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

import httpx

from vexora.integrations.connectors import common, vendors
from vexora.integrations.connectors.graylog import GraylogConnector

NOW_MS = int(datetime.now(UTC).timestamp() * 1000)


def _ev(i: int, prio: int = 3) -> dict[str, Any]:
    return {
        "event": {
            "id": f"01TESTEV{i}",
            "event_definition_id": "def-ssh",
            "event_definition_type": "aggregation-v1",
            "timestamp": "2026-11-24T03:00:00.000Z",
            "message": f"TEST FIXTURE SSH brute force {i}",
            "priority": prio,
            "source": "graylog-node",
            "fields": {"src_ip": "198.51.100.7", "target_user": "root"},
            "group_by_fields": {"hostname": "web01"},
        },
        "index_name": "gl-events_0",
    }


class FakeGraylog:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.bodies: list[dict[str, Any]] = []
        self.rows = [_ev(0), _ev(1, 2), _ev(2, 1)]

    def handler(self, req: httpx.Request) -> httpx.Response:
        user = base64.b64decode(req.headers["authorization"].split()[1]).decode()
        assert user == "test-token-123:token"
        if req.url.path == "/api/system":
            if self.status != 200:
                return httpx.Response(self.status, json={"message": "no"})
            return httpx.Response(200, json={"version": "6.1.4"})
        assert req.url.path == "/api/events/search" and req.method == "POST"
        assert req.headers["x-requested-by"] == "vexora"
        body = json.loads(req.content)
        self.bodies.append(body)
        assert body["filter"]["alerts"] == "only"
        per, page = body["per_page"], body["page"]
        chunk = self.rows[(page - 1) * per : page * per]
        return httpx.Response(200, json={"events": chunk, "total_events": len(self.rows)})


def gl(fake: FakeGraylog) -> GraylogConnector:
    return GraylogConnector(
        url="https://graylog.test.invalid:9000",
        token="test-token-123",
        transport=httpx.MockTransport(fake.handler),
    )


async def test_graylog_test_and_paging() -> None:
    fake = FakeGraylog()
    r = await gl(fake).test_connection()
    assert r.ok and r.version == "6.1.4", r.checks
    assert "3 alerts" in r.checks[-1].detail
    bad = await gl(FakeGraylog(status=401)).test_connection()
    assert not bad.ok and bad.checks[-1].key == "auth"

    a = gl(fake)
    fake.bodies.clear()
    p1 = await a.fetch_page(NOW_MS - 3_600_000, None, 2)
    assert len(p1.events) == 2 and p1.next_token["page"] == 2
    p2 = await a.fetch_page(0, p1.next_token, 2)
    assert len(p2.events) == 1 and p2.next_token is None
    # the window is frozen across pages
    assert fake.bodies[0]["timerange"] == fake.bodies[1]["timerange"]


def test_graylog_normalize_and_spec() -> None:
    a = GraylogConnector(url="https://g.invalid", token="test-token-123")
    al = a.normalize(common.RawEvent("event/x", "ref", _ev(0)["event"], [], None))
    assert al.severity == "high" and al.source_severity == "priority 3"
    assert al.category == "authentication" and "brute_force" in al.signals
    assert al.asset == "web01" and al.rule_id == "def-ssh"
    assert {"type": "ip", "value": "198.51.100.7"} in al.entities
    assert {"type": "user", "value": "root"} in al.entities
    low = a.normalize(common.RawEvent("event/y", "ref", _ev(2, 1)["event"], [], None))
    assert low.severity == "low"
    spec = next(v for v in vendors.VENDORS if v.vendor == "graylog")
    assert spec.kind == "siem"
    assert vendors.credential_identity(vendors.GraylogToken(token="test-token-123")) == "api key"
