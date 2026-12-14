"""Per-SIEM import filter: each adapter filters in its own scale, in the query where possible."""

from __future__ import annotations

import json
from typing import Any

import httpx

from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.elastic import ElasticSecurityConnector
from vexora.integrations.connectors.graylog import GraylogConnector
from vexora.integrations.connectors.qradar import QRadarConnector
from vexora.integrations.connectors.sentinel import SentinelConnector
from vexora.integrations.connectors.splunk import SplunkConnector
from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

GUID = "00000000-0000-0000-0000-000000000001"


def capture(seen: list[dict[str, Any]], response: Any) -> httpx.MockTransport:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "path": req.url.path,
                "params": dict(req.url.params),
                "body": json.loads(req.content) if req.content else None,
            }
        )
        return httpx.Response(200, json=response)

    return httpx.MockTransport(handler)


def _filters(body: dict[str, Any]) -> list[dict[str, Any]]:
    return body["query"]["bool"]["filter"]


async def test_wazuh_filters_rule_level_in_the_query() -> None:
    assert vendors.WazuhConfig(url="https://w.test.invalid").min_rule_level == 5  # default
    seen: list[dict[str, Any]] = []
    a = WazuhIndexerConnector(
        url="https://w.test.invalid",
        username="u",
        password="p",
        min_rule_level=5,
        transport=capture(seen, {"hits": {"hits": []}}),
    )
    await a.fetch_page(0, None, 10)
    assert {"range": {"rule.level": {"gte": 5}}} in _filters(seen[0]["body"])
    everything = WazuhIndexerConnector(
        url="https://w.test.invalid",
        username="u",
        password="p",
        min_rule_level=0,
        transport=capture(seen, {"hits": {"hits": []}}),
    )
    await everything.fetch_page(0, None, 10)
    assert len(_filters(seen[1]["body"])) == 1  # only the time range


async def test_elastic_filters_severity_in_the_query() -> None:
    seen: list[dict[str, Any]] = []
    a = ElasticSecurityConnector(
        url="https://e.test.invalid",
        api_key="k",
        min_severity="high",
        transport=capture(seen, {"hits": {"hits": []}}),
    )
    await a.fetch_page(0, None, 10)
    sev = _filters(seen[0]["body"])[1]["bool"]["should"][0]["terms"]["kibana.alert.severity"]
    assert sev == ["high", "critical"]
    low = ElasticSecurityConnector(
        url="https://e.test.invalid",
        api_key="k",
        min_severity="low",
        transport=capture(seen, {"hits": {"hits": []}}),
    )
    await low.fetch_page(0, None, 10)
    assert len(_filters(seen[1]["body"])) == 1  # 'low' = every Elastic severity


async def test_qradar_filters_magnitude_in_the_api_filter() -> None:
    assert vendors.QRadarConfig(url="https://q.test.invalid").min_magnitude == 2
    seen: list[dict[str, Any]] = []
    a = QRadarConnector(
        url="https://q.test.invalid", token="t" * 36, min_magnitude=4, transport=capture(seen, [])
    )
    a._types = {}  # skip the offense-type lookup
    await a.fetch_page(1000, None, 10)
    offenses = next(x for x in seen if x["path"].endswith("/offenses"))
    assert offenses["params"]["filter"] == "start_time >= 1000 and magnitude >= 4"


def test_splunk_and_sentinel_clauses() -> None:
    assert vendors.SplunkConfig(url="https://s.test.invalid").min_urgency == "low"
    s = SplunkConnector(
        url="https://s.test.invalid", username="u", password="p", min_urgency="medium"
    )
    assert s._urgency_clause() == ' urgency IN ("medium","high","critical")'
    all_ = SplunkConnector(
        url="https://s.test.invalid", username="u", password="p", min_urgency="informational"
    )
    assert all_._urgency_clause() == ""
    assert (
        vendors.SentinelConfig(tenant_id=GUID, client_id=GUID, workspace_id=GUID).min_severity
        == "Low"
    )
    m = SentinelConnector(
        tenant_id=GUID,
        client_id=GUID,
        client_secret="x" * 10,
        workspace_id=GUID,
        min_severity="Medium",
    )
    assert m._severity_clause() == " and AlertSeverity in ('Medium', 'High')"


async def test_graylog_drops_lower_priorities() -> None:
    rows = [
        {
            "event": {
                "id": f"E{p}",
                "priority": p,
                "timestamp": "2026-11-24T03:00:00.000Z",
                "message": f"p{p}",
            }
        }
        for p in (1, 2, 3, 4)
    ]
    g = GraylogConnector(
        url="https://g.test.invalid",
        token="test-token-123",
        min_priority=3,
        transport=capture([], {"events": rows}),
    )
    page = await g.fetch_page(0, None, 10)
    assert [e.source_event_id for e in page.events] == ["event/E3", "event/E4"]


def test_every_siem_exposes_its_filter_as_an_advanced_setting() -> None:
    expect = {
        "wazuh": "min_rule_level",
        "splunk": "min_urgency",
        "qradar": "min_magnitude",
        "microsoft": "min_severity",
        "elastic": "min_severity",
        "graylog": "min_priority",
    }
    for v in vendors.VENDORS:
        if v.kind != "siem":
            continue
        f = next(x for x in v.fields if x.key == expect[v.vendor])
        assert f.advanced and f.help and f.type == "select" and f.option_labels
        assert set(f.option_labels) == set(f.options or []) and str(f.default) in f.options
        assert str(v.config_model.model_fields[f.key].default) == str(f.default)
    wazuh = next(v for v in vendors.VENDORS if v.vendor == "wazuh")
    lvl = next(f for f in wazuh.fields if f.key == "min_rule_level")
    assert lvl.options == ["0", "3", "5", "7"] and lvl.option_labels["0"] == "All levels"
