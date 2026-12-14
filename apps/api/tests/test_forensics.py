"""Velociraptor forensics connector (VQL mocked; no server contacted)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from vexora.api.errors import ValidationFailed
from vexora.automation.forensics.velociraptor import ALLOWED_ARTIFACTS, Velociraptor
from vexora.automation.response.capabilities import CAPABILITIES, validate_target
from vexora.integrations.connectors.base import ConnectorError

CFG = """
ca_certificate: |
  -----BEGIN CERTIFICATE-----
  TEST
  -----END CERTIFICATE-----
client_cert: |
  -----BEGIN CERTIFICATE-----
  TEST
  -----END CERTIFICATE-----
client_private_key: |
  -----BEGIN PRIVATE KEY-----
  TEST-ONLY
  -----END PRIVATE KEY-----
api_connection_string: velociraptor.test.invalid:8001
name: vexora
"""
RULE = 'rule test_rule { strings: $a = "evil" condition: $a }'


def fake(clients: list[dict[str, Any]], flow_state: str = "FINISHED") -> tuple[Any, list[Any]]:
    seen: list[Any] = []

    async def q(statements: list[tuple[str, str]], env: dict[str, str]) -> list[dict[str, Any]]:
        seen.append((statements, env))
        vql = statements[-1][1]
        if "FROM info()" in vql:
            return [{"Hostname": "velo", "OS": "linux"}]
        if "count()" in vql:
            return [{"n": len(clients)}]
        if "FROM clients(" in vql:
            return [c for c in clients if c["hostname"].lower() == env["Host"].lower()]
        if "collect_client" in vql:
            assert json.loads(env["Artifacts"]) and "Spec" in env  # parameters only via env
            return [{"Flow": {"flow_id": "F.ABC123"}}]
        if "FROM flows(" in vql:
            return [{"state": flow_state, "total_collected_rows": 3}]
        if "FROM source(" in vql:
            return [{"Pid": 4, "Name": "System"}]
        return []

    return q, seen


def test_capability_params_are_validated() -> None:
    yara = CAPABILITIES["forensics.yara_scan"]
    assert validate_target(yara, "ws-01", {"yara_rule": RULE})[1]["yara_rule"] == RULE
    with pytest.raises(ValidationFailed):
        validate_target(yara, "ws-01", {"yara_rule": "not a rule"})
    arts = CAPABILITIES["forensics.collect_artifacts"]
    ok = validate_target(
        arts, "ws-01", {"artifacts": "Windows.System.Pslist, Windows.Network.Netstat"}
    )
    assert ok[1]["artifacts"] == ["Windows.System.Pslist", "Windows.Network.Netstat"]
    with pytest.raises(ValidationFailed):  # not on the read-only allowlist
        validate_target(arts, "ws-01", {"artifacts": ["Windows.Remediation.Quarantine"]})
    assert "Windows.KapeFiles.Targets" not in ALLOWED_ARTIFACTS  # only via the triage action


def test_bad_api_config_is_refused() -> None:
    with pytest.raises(ConnectorError, match="api_client YAML"):
        Velociraptor(api_config="not: [yaml")


async def test_plan_execute_and_results() -> None:
    q, seen = fake(
        [
            {"client_id": "C.win1", "hostname": "WS-01", "os": "windows"},
            {"client_id": "C.lin1", "hostname": "srv-01", "os": "linux"},
            {"client_id": "C.d1", "hostname": "dup", "os": "linux"},
            {"client_id": "C.d2", "hostname": "dup", "os": "linux"},
        ]
    )
    v = Velociraptor(api_config=CFG, query_fn=q)
    assert (await v.test_connection()).ok
    p = await v.plan("forensics.collect_triage", "ws-01", {})
    call = p.calls[0]["collect"]
    assert call["client_id"] == "C.win1" and "Windows.KapeFiles.Targets" in call["artifacts"]
    assert call["spec"]["Windows.KapeFiles.Targets"]["_SANS_Triage"] == "Y"
    lin = await v.plan("forensics.collect_triage", "srv-01", {})
    assert "Windows.KapeFiles.Targets" not in lin.calls[0]["collect"]["artifacts"]
    y = await v.plan("forensics.yara_scan", "ws-01", {"yara_rule": RULE})
    assert y.calls[0]["collect"]["spec"]["Windows.Detection.Yara.Process"]["YaraRule"] == RULE
    with pytest.raises(ConnectorError, match="Windows"):
        await v.plan("forensics.yara_scan", "srv-01", {"yara_rule": RULE})
    with pytest.raises(ConnectorError, match="refusing to guess"):
        await v.plan("forensics.collect_triage", "dup", {})
    with pytest.raises(ConnectorError, match="no Velociraptor client"):
        await v.plan("forensics.collect_triage", "ghost", {})
    # the host name reaches VQL as an environment variable, never inside the query text
    host_q = next(s for s in seen if "search=" in s[0][-1][1])
    assert "ws-01" not in host_q[0][-1][1] and host_q[1]["Host"] == "ws-01"

    res = await v.execute(p)
    assert res["collections"][0]["flow_id"] == "F.ABC123"
    r = await v.results("C.win1", "F.ABC123", ["Windows.System.Pslist"])
    assert r["state"]["state"] == "FINISHED" and r["rows"]["Windows.System.Pslist"][0]["Pid"] == 4
    running = Velociraptor(api_config=CFG, query_fn=fake([], "RUNNING")[0])
    assert (await running.results("C.x", "F.y", ["A"]))["rows"] == {}
