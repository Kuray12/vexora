"""response connectors, four-eyes response actions and playbooks (mock vendors only)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import SYSTEM, login, make_user
from vexora.api.context import Actor
from vexora.api.errors import Conflict, PermissionDenied, ValidationFailed
from vexora.automation.response import adapters as ad
from vexora.automation.response import playbooks as pb
from vexora.automation.response import service
from vexora.automation.response.models import Playbook, PlaybookRun, ResponseAction
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert

ALL = SYSTEM.permissions


class Vendor:
    """Scripted vendor API: records requests, answers by (method, path)."""

    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes, self.calls = routes, []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        ans = self.routes.get((req.method, req.url.path), (200, {}))
        status, body = ans(req) if callable(ans) else ans
        if isinstance(body, str):
            return httpx.Response(status, text=body)
        return httpx.Response(status, json=body)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    def sent(self, method: str, path: str) -> list[httpx.Request]:
        return [c for c in self.calls if c.method == method and c.url.path == path]


# --------------------------------------------------------------------------- adapters


async def test_crowdstrike_contain_and_ioc() -> None:
    v = Vendor(
        {
            ("POST", "/oauth2/token"): (201, {"access_token": "t"}),
            ("GET", "/devices/queries/devices/v1"): (200, {"resources": ["dev1"]}),
            ("GET", "/iocs/queries/indicators/v1"): (200, {"resources": ["ioc9"]}),
        }
    )
    a = ad.CrowdStrikeFalcon(
        base_url="https://api.crowdstrike.com",
        client_id="cid12345",
        client_secret="secret123",
        transport=v.transport,
    )
    assert (await a.test_connection()).ok
    plan = await a.plan("edr.contain_host", "WS01", {})
    assert plan.resolved == {"device_id": "dev1"} and "client_secret" not in json.dumps(
        plan.as_dict()
    )
    await a.execute(plan)
    req = v.sent("POST", "/devices/entities/devices-actions/v2")[0]
    assert req.url.params["action_name"] == "contain" and json.loads(req.content) == {
        "ids": ["dev1"]
    }
    assert req.headers["Authorization"] == "Bearer t"
    h = "a" * 64
    await a.execute(await a.plan("edr.block_hash", h, {}))
    ind = json.loads(v.sent("POST", "/iocs/entities/indicators/v1")[0].content)["indicators"][0]
    assert ind["type"] == "sha256" and ind["action"] == "prevent" and ind["value"] == h
    un = await a.plan("edr.unblock_hash", h, {})
    assert un.calls[0]["params"] == {"ids": "ioc9"}
    with pytest.raises(Exception, match="SHA-256 or MD5"):
        await a.plan("edr.block_hash", "b" * 40, {})


async def test_crowdstrike_refuses_ambiguous_host() -> None:
    v = Vendor(
        {
            ("POST", "/oauth2/token"): (201, {"access_token": "t"}),
            ("GET", "/devices/queries/devices/v1"): (200, {"resources": ["a", "b"]}),
        }
    )
    a = ad.CrowdStrikeFalcon(
        base_url="https://api.crowdstrike.com",
        client_id="cid12345",
        client_secret="secret123",
        transport=v.transport,
    )
    with pytest.raises(Exception, match="refusing to guess"):
        await a.plan("edr.contain_host", "WS01", {})


async def test_sentinelone_disconnect_and_blocklist() -> None:
    v = Vendor({("GET", "/web/api/v2.1/agents"): (200, {"data": [{"id": "42"}]})})
    a = ad.SentinelOne(
        url="https://x.sentinelone.net",
        api_token="tok12345",
        site_id="123456",
        transport=v.transport,
    )
    await a.execute(await a.plan("edr.contain_host", "WS01", {}))
    req = v.sent("POST", "/web/api/v2.1/agents/actions/disconnect")[0]
    assert json.loads(req.content) == {"filter": {"ids": ["42"]}}
    assert req.headers["Authorization"] == "ApiToken tok12345"
    plan = await a.plan("edr.block_hash", "c" * 40, {})
    assert len(plan.calls) == 3 and plan.calls[0]["json"]["filter"] == {"siteIds": ["123456"]}


async def test_trellix_tag_quarantine() -> None:
    systems = [{"EPOComputerProperties.ComputerName": "WS01"}]
    v = Vendor(
        {
            ("GET", "/remote/system.find"): (200, "OK:\r\n" + json.dumps(systems)),
            ("GET", "/remote/system.applyTag"): (200, "OK:\r\n1"),
            ("GET", "/remote/system.wakeupAgent"): (200, "OK:\r\n1"),
            ("GET", "/remote/core.help"): (200, "OK:\r\n[]"),
            ("GET", "/remote/system.findTag"): (200, "OK:\r\n" + json.dumps([{"tagName": "Q"}])),
        }
    )
    a = ad.TrellixEPO(
        url="https://epo:8443",
        username="u",
        password="p",
        quarantine_tag="Q",
        transport=v.transport,
    )
    assert (await a.test_connection()).ok
    await a.execute(await a.plan("edr.contain_host", "ws01", {}))
    req = v.sent("GET", "/remote/system.applyTag")[0]
    assert req.url.params["tagName"] == "Q" and req.url.params["names"] == "ws01"
    v.routes[("GET", "/remote/system.applyTag")] = (200, "Error 0 :\r\nNo permission")
    with pytest.raises(Exception, match="No permission"):
        await a.execute(await a.plan("edr.contain_host", "ws01", {}))


async def test_acronis_isolates_incident_workload() -> None:
    inc = "0c3a5f0e-1111-2222-3333-444455556666"
    v = Vendor(
        {
            ("POST", "/api/2/idp/token"): (200, {"access_token": "t"}),
            ("GET", f"/api/mdr/v1/incidents/{inc}"): (
                200,
                {"response_actions": [{"uri": "…/response_action?action=WORKLOAD_ISOLATE"}]},
            ),
            ("POST", f"/api/mdr/v1/incidents/{inc}/response_action"): (201, {"activity_id": "a1"}),
        }
    )
    a = ad.AcronisEDR(
        url="https://eu8.acronis.cloud",
        customer_id="c",
        client_id="id12345678",
        client_secret="secret123",
        transport=v.transport,
    )
    plan = await a.plan("edr.isolate_incident_workload", inc, {})
    assert plan.reversible is False
    res = await a.execute(plan)
    req = v.sent("POST", f"/api/mdr/v1/incidents/{inc}/response_action")[0]
    assert req.url.params["action"] == "WORKLOAD_ISOLATE" and res["responses"][0]["status"] == 201


async def test_wazuh_active_response() -> None:
    v = Vendor({("POST", "/security/user/authenticate"): (200, {"data": {"token": "jwt"}})})
    a = ad.WazuhActiveResponse(
        url="https://m:55000",
        username="u",
        password="p",
        agents_list="001,002",
        transport=v.transport,
    )
    await a.execute(await a.plan("network.block_ip", "45.33.32.9", {}))
    req = v.sent("PUT", "/active-response")[0]
    assert req.url.params["agents_list"] == "001,002"
    assert json.loads(req.content)["alert"]["data"]["srcip"] == "45.33.32.9"


async def test_panos_register_with_timeout() -> None:
    v = Vendor({("POST", "/api/"): (200, '<response status="success"><result/></response>')})
    a = ad.PaloAltoPanOS(
        url="https://fw", api_key="k" * 20, tag="vexora-block", vsys=None, transport=v.transport
    )
    plan = await a.plan("network.block_ip", "45.33.32.9", {"duration_minutes": 60})
    assert plan.native_expiry
    await a.execute(plan)
    req = v.sent("POST", "/api/")[0]
    body = httpx.QueryParams(req.content.decode())
    assert body["type"] == "user-id" and 'timeout="3600"' in body["cmd"]
    assert "45.33.32.9" in body["cmd"] and req.headers["X-PAN-KEY"] == "k" * 20
    v.routes[("POST", "/api/")] = (200, '<response status="error"><msg>bad key</msg></response>')
    with pytest.raises(Exception, match="bad key"):
        await a.execute(plan)


async def test_fortigate_block_is_idempotent() -> None:
    exists = (500, {"status": "error", "error": -5})
    v = Vendor(
        {
            ("POST", "/api/v2/cmdb/firewall/address"): exists,
            ("POST", "/api/v2/cmdb/firewall/addrgrp/VEXORA-BLOCK/member"): exists,
        }
    )
    a = ad.FortiGate(
        url="https://fgt",
        api_token="t" * 20,
        address_group="VEXORA-BLOCK",
        vdom="root",
        transport=v.transport,
    )
    plan = await a.plan("network.block_ip", "45.33.32.9", {"duration_minutes": 60})
    assert not plan.native_expiry
    await a.execute(plan)  # "already exists" counts as done
    v.routes[("POST", "/api/v2/cmdb/firewall/address")] = (500, {"error": -3})
    with pytest.raises(Exception, match="failed"):
        await a.execute(plan)


async def test_huawei_commands_over_ssh_runner() -> None:
    sent: list[list[str]] = []

    async def runner(cmds: list[str]) -> str:
        sent.append(cmds)
        return "ok"

    a = ad.HuaweiUSG(
        host="fw",
        port=22,
        username="u",
        password="p",
        host_key="ssh-ed25519 AAAA",
        block_command="firewall blacklist item source-ip {ip} {timeout}",
        unblock_command="undo firewall blacklist item source-ip {ip}",
        runner=runner,
    )
    await a.execute(await a.plan("network.block_ip", "45.33.32.9", {"duration_minutes": 30}))
    await a.execute(await a.plan("network.block_ip", "45.33.32.9", {}))
    await a.execute(await a.plan("network.unblock_ip", "45.33.32.9", {}))
    assert sent[0] == [
        "system-view",
        "firewall blacklist item source-ip 45.33.32.9 timeout 30",
        "return",
    ]
    assert sent[1][1] == "firewall blacklist item source-ip 45.33.32.9"
    assert sent[2][1] == "undo firewall blacklist item source-ip 45.33.32.9"


def test_huawei_command_templates_are_validated() -> None:
    from vexora.automation.response.sources import HuaweiConfig

    with pytest.raises(ValueError):
        HuaweiConfig(host="fw", block_command="firewall blacklist; reboot {ip}")
    with pytest.raises(ValueError):
        HuaweiConfig(host="fw", block_command="firewall blacklist item")


def test_catalogue_kinds() -> None:
    edr = {v.vendor for v in vendors.of_kind("edr")}
    net = {v.vendor for v in vendors.of_kind("network")}
    assert edr == {"crowdstrike", "sentinelone", "trellix", "acronis", "wazuh"}
    assert net == {"paloalto", "fortinet", "huawei", "syslog"}
    assert vendors.get("wazuh").kind == "siem"  # the SIEM connector stays the default


# --------------------------------------------------------------------------- flow


FW = Vendor({})
FW.routes[("GET", "/api/v2/monitor/system/status")] = (200, {"version": "v7.4.3"})


@pytest.fixture
async def firewall(monkeypatch) -> Any:  # type: ignore[no-untyped-def]
    FW.calls.clear()
    orig = isvc.build_adapter
    monkeypatch.setattr(isvc, "build_adapter", lambda c, **kw: orig(c, transport=FW.transport))
    async with get_sessionmaker()() as db:
        await db.execute(delete(ResponseAction))
        await db.execute(delete(PlaybookRun))
        await db.execute(delete(Connector).where(Connector.kind.in_(("edr", "network"))))
        spec = vendors.get("fortinet", "fortigate")
        cfg = spec.config_model(
            url="https://fgt.example", pinned_sha256="ab" * 32, protected_networks="45.33.40.0/24"
        )
        c = Connector(
            id=uuid.uuid4(),
            name=f"FGT {uuid.uuid4().hex[:4]}",
            kind="network",
            vendor="fortinet",
            product="fortigate",
            enabled=True,
            config=cfg.model_dump(),
            sync_interval_seconds=3600,
            credentials_encrypted=isvc._encrypt_credentials(
                spec.credentials_model(api_token="t" * 20)
            ),
            last_test_result={"ok": True, "checks": []},
            health="healthy",
        )
        db.add(c)
        await db.commit()
    yield c
    async with get_sessionmaker()() as db:
        await db.execute(delete(ResponseAction))
        await db.execute(delete(PlaybookRun))
        await db.execute(delete(Connector).where(Connector.id == c.id))
        await db.commit()


def _actor(u: Any) -> Actor:
    return Actor(user_id=u.id, label=u.email)


async def test_four_eyes_execution_and_reversal(firewall) -> None:  # type: ignore[no-untyped-def]
    req_user, approver = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        with pytest.raises(ValidationFailed, match="internal address"):
            await service.request(
                db,
                _actor(req_user),
                capability="network.block_ip",
                connector_id=firewall.id,
                target="10.1.2.3",
                params={},
                reason="test block",
            )
        with pytest.raises(ValidationFailed, match="never block"):
            await service.request(
                db,
                _actor(req_user),
                capability="network.block_ip",
                connector_id=firewall.id,
                target="45.33.40.7",
                params={},
                reason="test block",
            )
        a = await service.request(
            db,
            _actor(req_user),
            capability="network.block_ip",
            connector_id=firewall.id,
            target="45.33.32.50",
            params={"duration_minutes": 60},
            reason="brute force source",
        )
        assert a.status == "requested" and not FW.sent("POST", "/api/v2/cmdb/firewall/address")
        with pytest.raises(Conflict, match="already open"):
            await service.request(
                db,
                _actor(approver),
                capability="network.block_ip",
                connector_id=firewall.id,
                target="45.33.32.50",
                params={},
                reason="again please",
            )
        with pytest.raises(Conflict, match="approved"):
            await service.execute(db, _actor(approver), a.id, ALL)
        with pytest.raises(PermissionDenied, match="Four-eyes"):
            await service.review(db, _actor(req_user), a, "approve", None, {"response.approve"})
        await service.review(db, _actor(approver), a, "approve", "ok", {"response.approve"})
        a = await service.execute(db, _actor(approver), a.id, {"response.execute"})
        assert a.status == "succeeded", a.error
        assert a.expires_at is not None  # FortiGate has no native expiry
        assert FW.sent("POST", "/api/v2/cmdb/firewall/address")
        with pytest.raises(Conflict):  # cannot run twice
            await service.execute(db, _actor(approver), a.id, {"response.execute"})

        # duration elapsed → the worker lifts the block without a new approval
        a.expires_at = utcnow() - timedelta(minutes=1)
        await db.commit()
        assert await service.expire_due(db) == 1
        await db.refresh(a)
        rev = await db.get(ResponseAction, a.reversed_by_id)
        assert rev and rev.capability == "network.unblock_ip" and rev.status == "succeeded"
        assert rev.reviewed_by_label == "auto (duration approved)"
        assert FW.sent("DELETE", "/api/v2/cmdb/firewall/address/vexora-45.33.32.50")


async def test_failed_automatic_reversal_backs_off_and_gives_up(firewall) -> None:  # type: ignore[no-untyped-def]
    """An unreachable firewall must not get a new unblock action every worker cycle."""
    req_user, approver = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    path = "/api/v2/cmdb/firewall/address/vexora-45.33.32.51"
    async with get_sessionmaker()() as db:
        a = await service.request(
            db,
            _actor(req_user),
            capability="network.block_ip",
            connector_id=firewall.id,
            target="45.33.32.51",
            params={"duration_minutes": 60},
            reason="brute force source",
        )
        await service.review(db, _actor(approver), a, "approve", "ok", {"response.approve"})
        a = await service.execute(db, _actor(approver), a.id, {"response.execute"})
        assert a.status == "succeeded" and a.expires_at is not None
        FW.routes[("DELETE", path)] = (500, {"error": "device busy"})
        try:
            for attempt in range(1, service.EXPIRY_MAX_ATTEMPTS + 1):
                a.expires_at = utcnow() - timedelta(minutes=1)
                await db.commit()
                assert await service.expire_due(db) == 1
                assert await service.expire_due(db) == 0  # not again in the same minute
                await db.refresh(a)
                if attempt < service.EXPIRY_MAX_ATTEMPTS:
                    assert a.expires_at is not None and a.expires_at > utcnow()
                    assert f"attempt {attempt} failed" in (a.error or "")
            assert a.expires_at is None and "lift the block manually" in (a.error or "")
            assert await service.expire_due(db) == 0
            reversals = (
                await db.scalars(select(ResponseAction).where(ResponseAction.reverses_id == a.id))
            ).all()
            assert len(reversals) == service.EXPIRY_MAX_ATTEMPTS
            assert {r.status for r in reversals} == {"failed"}
        finally:
            FW.routes.pop(("DELETE", path), None)
        # the device is back: the analyst undoes it by hand and the note clears
        r = await service.reverse(db, _actor(req_user), a, "device reachable again")
        assert r.status == "requested"


async def test_self_approval_and_plan_change(firewall) -> None:  # type: ignore[no-untyped-def]
    boss = await make_user("super_admin")
    async with get_sessionmaker()() as db:
        a = await service.request(
            db,
            _actor(boss),
            capability="network.block_ip",
            connector_id=firewall.id,
            target="45.33.32.51",
            params={},
            reason="test self approval",
        )
        with pytest.raises(ValidationFailed, match="justification"):
            await service.review(db, _actor(boss), a, "approve", "ok", ALL)
        await service.review(db, _actor(boss), a, "approve", "single-person on-call tonight", ALL)
        assert a.review_note.startswith("[self-approval]")
        # the connector's block group changes after approval → the approved payload is stale
        c = await db.get(Connector, firewall.id)
        c.config = {**c.config, "address_group": "OTHER"}
        await db.commit()
        a = await service.execute(db, _actor(boss), a.id, ALL)
        assert a.status == "failed" and "changed since approval" in (a.error or "")


async def test_api_rbac_and_review_binding(app, firewall) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as ir,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(mgr, await make_user("soc_manager"))
        await login(ir, await make_user("incident_responder"))
        body = {
            "capability": "network.block_ip",
            "connector_id": str(firewall.id),
            "target": "45.33.32.60",
            "reason": "API test",
        }
        assert (await l1.post("/api/v1/response/actions", json=body)).status_code == 403
        prev = (await ir.post("/api/v1/response/actions/preview", json=body)).json()
        assert prev["plan"]["calls"][0]["path"] == "/api/v2/cmdb/firewall/address"
        a = (await ir.post("/api/v1/response/actions", json=body)).json()
        assert a["plan_sha256"] == prev["plan_sha256"] and a["can"]["execute"] is False
        r = await mgr.post(
            f"/api/v1/response/actions/{a['id']}/review",
            json={"decision": "approve", "plan_sha256": "0" * 64},
        )
        assert r.status_code == 409
        r = await mgr.post(
            f"/api/v1/response/actions/{a['id']}/review",
            json={"decision": "approve", "plan_sha256": a["plan_sha256"]},
        )
        assert r.json()["status"] == "approved"
        assert (await mgr.post(f"/api/v1/response/actions/{a['id']}/execute")).status_code == 403
        r = await ir.post(f"/api/v1/response/actions/{a['id']}/execute")
        assert r.json()["status"] == "succeeded", r.text
        mine = (await mgr.get("/api/v1/response/actions", params={"awaiting_me": True})).json()
        assert all(x["status"] == "requested" for x in mine["items"])
        caps = {c["key"]: c for c in (await ir.get("/api/v1/response/capabilities")).json()}
        assert caps["network.block_ip"]["connectors"][0]["usable"]
        assert caps["edr.contain_host"]["connectors"] == []


# --------------------------------------------------------------------------- playbooks


async def _alert(**kw: Any) -> uuid.UUID:
    tag = uuid.uuid4().hex[:8]
    a = Alert(
        id=uuid.uuid4(),
        connector_id=None,
        source_vendor="wazuh",
        source_product="wazuh-indexer",
        source_event_id=f"PB-{tag}",
        source_ref=f"pb/{tag}",
        source_alert_id=None,
        event_time=utcnow(),
        event_time_raw=None,
        severity=kw.get("severity", "high"),
        source_severity="level 10",
        source_level=10,
        title="sshd brute force",
        rule_id="5712",
        rule_groups=[],
        category=kw.get("category", "authentication"),
        signals=kw.get("signals", ["brute_force"]),
        mitre_techniques=[],
        mitre_tactics=[],
        entities=kw.get(
            "entities",
            [
                {"type": "ip", "value": "45.33.32.70"},
                {"type": "ip", "value": "192.168.1.5"},
                {"type": "host", "value": "soc"},
            ],
        ),
        asset="soc",
        raw={},
        ingested_at=utcnow(),
    )
    async with get_sessionmaker()() as db:
        db.add(a)
        await db.commit()
    return a.id


async def test_playbook_proposes_actions_only_for_matching_public_ips(firewall) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await pb.sync_builtin(db)
        p = await db.scalar(select(Playbook).where(Playbook.key == "vx-pb-bruteforce-block"))
        p.enabled, p.enabled_at, p.auto_cursor = True, utcnow() - timedelta(seconds=5), None
        await db.commit()
    aid = await _alert()
    other = await _alert(signals=["malware_detected"], category="malware")
    async with get_sessionmaker()() as db:
        assert await pb.run_auto(db) >= 1
        assert await pb.run_auto(db) == 0  # each (playbook, alert) once
        runs = (
            await db.scalars(select(PlaybookRun).where(PlaybookRun.alert_id.in_([aid, other])))
        ).all()
        assert [r.alert_id for r in runs] == [aid]
        acts = (
            await db.scalars(select(ResponseAction).where(ResponseAction.alert_id == aid))
        ).all()
        assert [(x.target, x.status, x.params) for x in acts] == [
            ("45.33.32.70", "requested", {"duration_minutes": 1440})
        ]  # private IP skipped
        assert not FW.sent("POST", "/api/v2/cmdb/firewall/address")  # nothing executed
        assert "awaiting approval" in (runs[0].summary or "")
        p = await db.scalar(select(Playbook).where(Playbook.key == "vx-pb-bruteforce-block"))
        p.enabled = False
        await db.commit()


async def test_playbook_without_connector_reports_it_and_api(app, firewall) -> None:  # type: ignore[no-untyped-def]
    aid = await _alert(
        signals=["malware_detected"],
        category="malware",
        entities=[{"type": "host", "value": "ws01"}, {"type": "file_hash", "value": "d" * 64}],
    )
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as ir,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(ir, await make_user("incident_responder"))
        books = {b["key"]: b for b in (await ir.get("/api/v1/playbooks")).json()}
        mal = books["vx-pb-malware-contain"]
        assert {r["capability"]: r["connectors"] for r in mal["readiness"]} == {
            "edr.contain_host": [],
            "edr.block_hash": [],
            "forensics.collect_triage": [],
        }
        assert (
            await ir.put(f"/api/v1/playbooks/{mal['id']}/enabled", json={"enabled": True})
        ).status_code == 403
        r = await eng.put(f"/api/v1/playbooks/{mal['id']}/enabled", json={"enabled": True})
        assert r.json()["enabled"] is True
        await eng.put(f"/api/v1/playbooks/{mal['id']}/enabled", json={"enabled": False})
        matching = [x["key"] for x in (await ir.get(f"/api/v1/playbooks/for-alert/{aid}")).json()]
        assert matching == ["vx-pb-malware-contain"]
        run = (
            await ir.post(f"/api/v1/playbooks/{mal['id']}/run", json={"alert_id": str(aid)})
        ).json()
        contain = next(s for s in run["steps"] if s["id"] == "contain")
        assert "no enabled, validated connector" in contain["items"][0]["skipped"]
        assert run["summary"] == "evidence gathered; no action proposed"


async def test_incident_type_playbooks_match_and_carry_procedures(app) -> None:  # type: ignore[no-untyped-def]
    phish = await _alert(
        severity="medium",
        category="phishing",
        signals=[],
        entities=[{"type": "url", "value": "https://login-example.invalid/x"}],
    )
    ransom = await _alert(severity="high", category="malware", signals=[])
    async with get_sessionmaker()() as db:
        (await db.get(Alert, ransom)).title = "Ransomware: shadow copies deleted with vssadmin"
        (await db.get(Alert, phish)).title = "Phishing e-mail with a credential harvesting link"
        await db.commit()
    critical = await _alert(severity="critical", category="other", signals=[])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as ir:
        await login(ir, await make_user("incident_responder"))
        books = {b["key"]: b for b in (await ir.get("/api/v1/playbooks")).json()}

        async def matching(aid: uuid.UUID) -> set[str]:
            r = await ir.get(f"/api/v1/playbooks/for-alert/{aid}")
            return {x["key"] for x in r.json()}

        assert "vx-pb-phishing" in await matching(phish)
        assert "vx-pb-ransomware" in await matching(ransom)
        assert "vx-pb-ransomware" not in await matching(phish)
        assert await matching(critical) >= {"vx-pb-critical-incident"}
        for key in ("vx-pb-phishing", "vx-pb-ransomware", "vx-pb-critical-incident"):
            d = books[key]["definition"]
            assert d["procedure"] and d["references"], key
            assert any("socfortress" in r["url"] for r in d["references"])
        takeover = books["vx-pb-account-takeover"]
        assert takeover["version"] == "1.1.0" and takeover["definition"]["procedure"]
        caps = {r["capability"] for r in takeover["readiness"]}
        assert "identity.revoke_sessions" in caps  # user-targeted actions are allowed now
        assert not any(
            r["capability"].startswith("network.")
            for r in books["vx-pb-critical-incident"]["readiness"]
        )


def test_user_steps_validate_against_user_capabilities() -> None:
    ok = pb.Definition.model_validate({"trigger": {}, "steps": [pb.REVOKE]})
    assert ok.steps[0].for_each == "user"
    with pytest.raises(ValueError, match="acts on 'user' entities"):
        pb.Definition.model_validate({"trigger": {}, "steps": [{**pb.REVOKE, "for_each": "host"}]})


# --------------------------------------------------------------------------- alert ingestion


def cm_ms(iso: str) -> int:
    from vexora.integrations.connectors import common as cm

    return cm.to_ms(cm.parse_iso(iso))  # type: ignore[arg-type]


async def test_crowdstrike_alerts_ingest() -> None:
    alert = {
        "composite_id": "c:1",
        "created_timestamp": "2026-11-19T01:02:03Z",
        "severity": 70,
        "severity_name": "High",
        "name": "MaliciousFile",
        "display_name": "Malware blocked",
        "tactic": "Execution",
        "technique_id": "T1204",
        "sha256": "e" * 64,
        "device": {"hostname": "WS01", "local_ip": "10.0.0.5"},
        "user_name": "alice",
    }
    low = {**alert, "composite_id": "c:2", "severity": 10, "severity_name": "Low"}
    v = Vendor(
        {
            ("POST", "/oauth2/token"): (201, {"access_token": "t"}),
            ("GET", "/alerts/queries/alerts/v2"): (200, {"resources": ["c:1", "c:2"]}),
            ("POST", "/alerts/entities/alerts/v2"): (200, {"resources": [alert, low]}),
        }
    )
    a = ad.CrowdStrikeFalcon(
        base_url="https://api.crowdstrike.com",
        client_id="cid12345",
        client_secret="secret123",
        min_severity="medium",
        transport=v.transport,
    )
    page = await a.fetch_page(0, None, 100)
    assert [e.source_event_id for e in page.events] == ["falcon/c:1"] and page.next_token is None
    flt = v.sent("GET", "/alerts/queries/alerts/v2")[0].url.params["filter"]
    assert flt.startswith("created_timestamp:>=")
    c = a.normalize(page.events[0])
    assert (c.severity, c.category, c.asset) == ("high", "malware", "WS01")
    assert c.mitre_techniques == ["T1204"]
    assert {"type": "file_hash", "value": "e" * 64} in c.entities
    assert "malware_detected" in c.signals


async def test_sentinelone_threats_ingest() -> None:
    t = {
        "id": "77",
        "threatInfo": {
            "threatName": "evil.exe",
            "classification": "Trojan",
            "confidenceLevel": "malicious",
            "sha1": "f" * 40,
            "createdAt": "2026-11-19T01:00:00Z",
        },
        "agentRealtimeInfo": {"agentComputerName": "WS02"},
        "agentDetectionInfo": {"agentIpV4": "10.0.0.6"},
    }
    v = Vendor(
        {
            ("GET", "/web/api/v2.1/threats"): (
                200,
                {"data": [t], "pagination": {"nextCursor": "abc"}},
            )
        }
    )
    a = ad.SentinelOne(
        url="https://x.sentinelone.net", api_token="tok12345", site_id=None, transport=v.transport
    )
    page = await a.fetch_page(0, None, 50)
    assert page.next_token == "abc"
    c = a.normalize(page.events[0])
    assert c.title == "evil.exe (Trojan)" and c.severity == "high" and c.asset == "WS02"


async def test_trellix_events_ingest_decodes_ips() -> None:
    row = {
        "EPOEvents.AutoID": 5,
        "EPOEvents.DetectedUTC": "2026-11-19T01:00:00",
        "EPOEvents.ThreatName": "EICAR test file",
        "EPOEvents.ThreatType": "test",
        "EPOEvents.ThreatCategory": "av.detect",
        "EPOEvents.ThreatSeverity": 2,
        "EPOEvents.TargetHostName": "WS03",
        "EPOEvents.TargetIPV4": 1084752138,
    }
    v = Vendor({("GET", "/remote/core.executeQuery"): (200, "OK:\r\n" + json.dumps([row]))})
    a = ad.TrellixEPO(
        url="https://epo:8443",
        username="u",
        password="p",
        quarantine_tag="Q",
        transport=v.transport,
    )
    page = await a.fetch_page(0, None, 100)
    c = a.normalize(page.events[0])
    # 1084752138 + 2^31 = 3232235786 = 192.168.1.10
    assert {"type": "ip", "value": "192.168.1.10"} in c.entities
    assert c.category == "malware" and c.severity == "high" and c.asset == "WS03"
    assert "EPOEvents.AutoID" in v.sent("GET", "/remote/core.executeQuery")[0].url.params["order"]


async def test_acronis_incidents_ingest_filters_old() -> None:
    new = {
        "incident_id": "i-new",
        "severity": "HIGH",
        "created_at": "2099-01-01T00:00:00Z",
        "host_name": "SRV1",
        "incident_categories": ["MALWARE_DETECTED"],
    }
    old = {**new, "incident_id": "i-old", "created_at": "2001-01-01T00:00:00Z"}
    v = Vendor(
        {
            ("POST", "/api/2/idp/token"): (200, {"access_token": "t"}),
            ("GET", "/api/mdr/v1/incidents"): (200, {"items": [new, old], "cursor": None}),
        }
    )
    a = ad.AcronisEDR(
        url="https://eu8.acronis.cloud",
        customer_id="c",
        client_id="id12345678",
        client_secret="secret123",
        transport=v.transport,
    )
    page = await a.fetch_page(cm_ms("2026-01-01T00:00:00Z"), None, 100)
    assert [e.source_event_id for e in page.events] == ["acronis/i-new"]
    c = a.normalize(page.events[0])
    assert c.category == "malware" and "malware detected" in c.title


PAN_LOG = (
    '<response status="success"><result><job><status>FIN</status></job>'
    "<log><logs><entry><serial>001</serial><seqno>9</seqno>"
    "<receive_time>2026/11/19 08:00:00</receive_time><subtype>spyware</subtype>"
    "<threatid>Cobalt Strike C2(86000)</threatid><severity>critical</severity>"
    "<src>10.0.0.7</src><dst>45.33.32.9</dst><action>reset-both</action>"
    "</entry></logs></log></result></response>"
)


async def test_panos_threat_log_ingest() -> None:
    def api(req: httpx.Request) -> tuple[int, str]:
        p = httpx.QueryParams(req.content.decode())
        if p.get("action") == "get":
            return 200, PAN_LOG
        return 200, '<response status="success"><result><job>42</job></result></response>'

    v = Vendor({("POST", "/api/"): api})
    a = ad.PaloAltoPanOS(
        url="https://fw",
        api_key="k" * 20,
        tag="t",
        vsys=None,
        min_severity="high",
        log_timezone="Asia/Jakarta",
        transport=v.transport,
    )
    page = await a.fetch_page(cm_ms("2026-11-19T00:00:00Z"), None, 100)
    q = httpx.QueryParams(v.calls[0].content.decode())
    assert q["log-type"] == "threat" and "(severity geq high)" in q["query"]
    assert "2026/11/19 07:00:00" in q["query"]  # 00:00 UTC in the firewall's zone (UTC+7)
    c = a.normalize(page.events[0])
    assert c.title.startswith("Cobalt Strike C2") and c.severity == "critical"
    assert "outbound_c2" in c.signals and c.event_time.hour == 1  # 08:00 WIB = 01:00 UTC
    assert page.events[0].source_event_id == "panos/001/9"


async def test_fortigate_utm_logs_ingest_both_subtypes() -> None:
    ips = {
        "logid": "0419016384",
        "eventtime": 1,
        "sessionid": 5,
        "devid": "FGT1",
        "attack": "SSH.Brute.Force",
        "severity": "high",
        "srcip": "45.33.32.10",
        "dstip": "10.0.0.8",
        "action": "dropped",
        "_metadata": {"timestamp": 1_700_000_000_000},
    }
    av = {
        "logid": "0211008192",
        "eventtime": 2,
        "devid": "FGT1",
        "virus": "EICAR_TEST_FILE",
        "srcip": "45.33.32.11",
        "dstip": "10.0.0.9",
        "action": "blocked",
        "_metadata": {"timestamp": 1_700_000_001_000},
    }
    v = Vendor(
        {
            ("GET", "/api/v2/log/disk/utm/ips"): (200, {"results": [ips]}),
            ("GET", "/api/v2/log/disk/utm/virus"): (200, {"results": [av]}),
        }
    )
    a = ad.FortiGate(
        url="https://fgt",
        api_token="t" * 20,
        address_group="G",
        vdom="root",
        min_severity="high",
        transport=v.transport,
    )
    p1 = await a.fetch_page(0, None, 100)
    p2 = await a.fetch_page(0, p1.next_token, 100)
    assert p2.next_token is None
    got = [a.normalize(e) for e in p1.events + p2.events]
    assert [(g.category, g.severity) for g in got] == [("network", "high"), ("malware", "high")]
    flt = v.sent("GET", "/api/v2/log/disk/utm/ips")[0].url.params["filter"]
    assert flt.startswith("_metadata.timestamp>=")


async def test_action_connector_imports_alerts_when_opted_in(firewall) -> None:  # type: ignore[no-untyped-def]
    ips = {
        "logid": "0419016384",
        "eventtime": 7,
        "sessionid": 9,
        "devid": "FGT1",
        "attack": "SSH.Brute.Force",
        "severity": "critical",
        "srcip": "45.33.32.20",
        "dstip": "10.0.0.8",
        "action": "dropped",
        "_metadata": {"timestamp": int(utcnow().timestamp() * 1000)},
    }
    FW.routes[("GET", "/api/v2/log/disk/utm/ips")] = (200, {"results": [ips]})
    FW.routes[("GET", "/api/v2/log/disk/utm/virus")] = (200, {"results": []})
    FW.routes[("GET", "/api/v2/cmdb/firewall/addrgrp/VEXORA-BLOCK")] = (200, {})
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, firewall.id)
        job = await isvc.sync(db, c)  # opt-in off → health check only
        assert job.status == "succeeded" and job.inserted == 0, job.error
        assert not FW.sent("GET", "/api/v2/log/disk/utm/ips")
        c.config = {**c.config, "ingest_alerts": "on", "orchestrate_min_severity": "none"}
        await db.commit()
        job = await isvc.sync(db, c)
        assert job.status == "succeeded" and job.inserted == 1, job.error
        row = await db.scalar(select(Alert).where(Alert.connector_id == c.id))
        assert row and row.source_vendor == "fortinet" and row.severity == "critical"
        job = await isvc.sync(db, c)
        assert job.inserted == 0 and job.duplicates == 1  # idempotent
        await db.execute(delete(Alert).where(Alert.connector_id == c.id))
        await db.commit()


async def test_owasp_agentic_skill_playbooks_are_on_by_default_and_match_on_keywords() -> None:
    keys = ["owasp-ast-malicious-skill", "owasp-ast-skill-data-breach", "owasp-ast-supply-chain"]
    async with get_sessionmaker()() as db:
        await db.execute(delete(Playbook).where(Playbook.key.in_(keys)))
        await db.commit()
        await pb.sync_builtin(db)
        books = {
            p.key: p
            for p in (await db.scalars(select(Playbook).where(Playbook.key.in_(keys)))).all()
        }
        assert set(books) == set(keys)
        assert all(p.enabled and p.enabled_at for p in books.values())  # default on
        assert all(len(p.definition["procedure"]) >= 2 for p in books.values())
        assert all("CC BY-SA 4.0" in p.definition["attribution"] for p in books.values())
        books["owasp-ast-supply-chain"].enabled = False  # an admin turns one off
        await db.commit()
        await pb.sync_builtin(db)  # a later deploy keeps that choice
        p = await db.scalar(select(Playbook).where(Playbook.key == "owasp-ast-supply-chain"))
        assert p is not None and p.enabled is False

        def alert(title: str, **kw: Any) -> Alert:
            return Alert(
                title=title,
                rule_groups=kw.get("groups", []),
                severity=kw.get("severity", "high"),
                category="other",
                signals=kw.get("signals", []),
                entities=[],
            )

        skill = books["owasp-ast-malicious-skill"].definition
        breach = books["owasp-ast-skill-data-breach"].definition
        chain = books["owasp-ast-supply-chain"].definition
        assert await pb.matches(db, skill, alert("Malicious skill installed on agent host"))
        assert await pb.matches(db, skill, alert("Process spawned", groups=["mcp"]))
        assert not await pb.matches(db, skill, alert("Skillful sshd brute force"))  # whole words
        assert not await pb.matches(db, skill, alert("MCP server call", severity="low"))
        assert not await pb.matches(db, breach, alert("Prompt injection detected"))  # no exfil
        assert await pb.matches(
            db, breach, alert("AI agent skill sending data out", signals=["data_exfiltration"])
        )
        assert not await pb.matches(
            db, breach, alert("Large upload to file share", signals=["data_exfiltration"])
        )
        assert await pb.matches(db, chain, alert("Typosquatting package pulled by build"))
        await db.execute(delete(Playbook).where(Playbook.key.in_(keys)))
        await db.commit()


async def test_playbook_run_stores_enrichment_with_datetimes(firewall, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Regression: a TI match returns datetimes (first/last seen); the run must still be saved."""
    import dataclasses
    from datetime import UTC, datetime

    from vexora.ai_intelligence.skills.tools import TOOLS

    async def rep(ctx: Any, value: str) -> dict[str, Any]:
        return {"reputation": [{"source": "test", "score": 90, "last_seen": datetime.now(UTC)}]}

    monkeypatch.setitem(
        TOOLS, "ti.ip_reputation", dataclasses.replace(TOOLS["ti.ip_reputation"], run=rep)
    )
    async with get_sessionmaker()() as db:
        await pb.sync_builtin(db)
        p = await db.scalar(select(Playbook).where(Playbook.key == "vx-pb-bruteforce-block"))
        assert p is not None
        p.enabled, p.enabled_at, p.auto_cursor = True, utcnow() - timedelta(seconds=5), None
        await db.commit()
    aid = await _alert()
    async with get_sessionmaker()() as db:
        assert await pb.run_auto(db) >= 1
        run = await db.scalar(select(PlaybookRun).where(PlaybookRun.alert_id == aid))
        assert run is not None and run.status == "completed"
        rep_step = next(s for s in run.steps if s["id"] == "ip_rep")
        assert isinstance(rep_step["items"][0]["result"]["reputation"][0]["last_seen"], str)
        p = await db.scalar(select(Playbook).where(Playbook.key == "vx-pb-bruteforce-block"))
        assert p is not None
        p.enabled = False
        await db.commit()
