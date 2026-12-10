"""Connection options for firewalls and the pull-based blocklist feed."""

from __future__ import annotations

import base64
import uuid
from datetime import timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from vexora.api.context import Actor
from vexora.api.errors import ValidationFailed
from vexora.automation.response import service
from vexora.automation.response.feed.models import BlocklistEntry, BlocklistFeed
from vexora.automation.response.models import ResponseAction
from vexora.core.audit.models import AuditLog
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.integrations.syslog import status


def _actor(u: Any) -> Actor:
    return Actor(user_id=u.id, label=u.email)


def test_each_firewall_offers_connection_options_with_notes() -> None:
    net = vendors.of_kind("network")
    by_vendor: dict[str, list[vendors.VendorSpec]] = {}
    for v in net:
        by_vendor.setdefault(v.vendor, []).append(v)
    assert [v.method for v in by_vendor["fortinet"]] == ["REST API", "Syslog + blocklist feed"]
    assert [v.method for v in by_vendor["paloalto"]] == ["XML API", "Syslog + blocklist feed"]
    assert [v.method for v in by_vendor["huawei"]] == ["SSH", "Syslog only"]
    for v in net:
        assert v.method and len(v.method_note) > 60, v.product
        assert v.public()["method_note"] == v.method_note
    # every variant has its own config model, so a stored config maps back to its product
    models = [v.config_model for v in net]
    assert len(set(models)) == len(models)
    fgt = vendors.get("fortinet", "fortigate-syslog")
    assert {f.key for f in fgt.fields} >= {"response_mode", "syslog_sources", "protected_networks"}
    assert "url" not in {f.key for f in fgt.fields}
    note = next(f for f in fgt.fields if f.key == "response_mode")
    assert note.option_labels and "next pull" in (note.help or "")


@pytest.fixture
async def feed_fw() -> Any:
    spec = vendors.get("fortinet", "fortigate-syslog")
    cfg = spec.config_model(syslog_sources="192.0.2.10", protected_networks="45.33.40.0/24")
    async with get_sessionmaker()() as db:
        c = Connector(
            id=uuid.uuid4(),
            name=f"FGT feed {uuid.uuid4().hex[:4]}",
            kind="network",
            vendor="fortinet",
            product="fortigate-syslog",
            enabled=True,
            config=cfg.model_dump(),
            sync_interval_seconds=300,
            credentials_encrypted=isvc._encrypt_credentials(spec.credentials_model()),
            last_test_result={"ok": True, "checks": []},
            health="healthy",
        )
        db.add(c)
        await db.commit()
    yield c
    async with get_sessionmaker()() as db:
        await db.execute(delete(ResponseAction).where(ResponseAction.connector_id == c.id))
        await db.execute(delete(Connector).where(Connector.id == c.id))
        await db.execute(delete(SystemSetting).where(SystemSetting.key == status.KEY))
        await db.commit()


def _basic(token: str, user: str = "vexora") -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}


async def test_feed_block_through_four_eyes_and_pull(app, feed_fw) -> None:  # type: ignore[no-untyped-def]
    req_user, approver = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    admin = await make_user("administrator")
    async with get_sessionmaker()() as db:
        with pytest.raises(ValidationFailed, match="never block"):
            await service.request(
                db,
                _actor(req_user),
                capability="network.block_ip",
                connector_id=feed_fw.id,
                target="45.33.40.7",
                params={},
                reason="protected range",
            )
        a = await service.request(
            db,
            _actor(req_user),
            capability="network.block_ip",
            connector_id=feed_fw.id,
            target="45.33.32.50",
            params={"duration_minutes": 60},
            reason="brute force source",
        )
        assert "next pulls the feed" in a.plan["summary"]
        await service.review(db, _actor(approver), a, "approve", "ok", {"response.approve"})
        a = await service.execute(db, _actor(approver), a.id, {"response.execute"})
        assert a.status == "succeeded", a.error
        assert a.expires_at is not None  # VEXORA lifts it after the approved duration
        values = (
            await db.scalars(
                select(BlocklistEntry.value).where(BlocklistEntry.connector_id == feed_fw.id)
            )
        ).all()
        assert values == ["45.33.32.50"]

    url = f"/api/v1/feeds/{feed_fw.id}/blocklist.txt"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as http:
        assert (await http.get(url)).status_code == 401  # no credentials generated yet
        await login(http, admin)
        info = (await http.get(f"/api/v1/integrations/connectors/{feed_fw.id}/feed")).json()
        assert info["enabled"] and not info["has_token"] and info["url"].endswith(url)
        assert info["entries"][0]["value"] == "45.33.32.50"
        tok = (await http.post(f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token")).json()
        token = tok["token"]
        assert tok["username"] == "vexora" and len(token) >= 32

    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as fw:
        r = await fw.get(url, headers=_basic(token))
        assert r.status_code == 200 and r.text == "45.33.32.50\n"
        assert r.headers["content-type"].startswith("text/plain")
        r = await fw.get(url, headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        for bad in (
            _basic("wrong-token-value"),
            _basic(token, user="admin"),
            {"Authorization": "Basic !!"},
        ):
            r = await fw.get(url, headers=bad)
            assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]
        other = f"/api/v1/feeds/{uuid.uuid4()}/blocklist.txt"
        assert (await fw.get(other, headers=_basic(token))).status_code == 401  # same answer

    async with get_sessionmaker()() as db:
        st = await db.get(BlocklistFeed, feed_fw.id)
        assert st and st.pulls == 2 and st.last_pull_at is not None
        assert await db.scalar(
            select(AuditLog.id).where(
                AuditLog.action == "connector.feed_token", AuditLog.resource_id == str(feed_fw.id)
            )
        )
        # duration elapsed → the worker removes it from the feed
        a = await db.get(ResponseAction, a.id)
        assert a is not None
        a.expires_at = utcnow() - timedelta(minutes=1)
        await db.commit()
        assert await service.expire_due(db) == 1
        assert not (
            await db.scalars(
                select(BlocklistEntry).where(BlocklistEntry.connector_id == feed_fw.id)
            )
        ).all()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as http:
        await login(http, admin)
        new = (await http.post(f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token")).json()
        assert (await http.get(url, headers=_basic(token))).status_code == 401  # rotated
        r = await http.get(url, headers=_basic(new["token"]))
        assert r.status_code == 200 and r.text == ""
        # an L2 analyst cannot read or rotate the credentials
        await login(http, await make_user("soc_analyst_l2"))
        assert (
            await http.post(f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token")
        ).status_code == 403

    async with get_sessionmaker()() as db:  # disabled connector → feed refused
        c = await db.get(Connector, feed_fw.id)
        assert c is not None
        c.enabled = False
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as fw:
        assert (await fw.get(url, headers=_basic(new["token"]))).status_code == 401


async def test_alerts_only_mode_has_no_actions(feed_fw) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, feed_fw.id)
        assert c is not None
        assert service.capabilities_of(c) == ("network.block_ip", "network.unblock_ip")
        c.config = {**c.config, "response_mode": "none"}
        await db.commit()
        assert service.capabilities_of(c) == ()
        with pytest.raises(ValidationFailed, match="does not support"):
            await service.request(
                db,
                _actor(await make_user("soc_analyst_l2")),
                capability="network.block_ip",
                connector_id=c.id,
                target="45.33.32.51",
                params={},
                reason="should be refused",
            )
        huawei = vendors.get("huawei", "usg-syslog").config_model(syslog_sources="192.0.2.20")
        assert huawei.response_mode == "none"  # Huawei: alerts only unless chosen


async def test_connection_test_reports_receiver_and_feed(feed_fw) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        c = await db.get(Connector, feed_fw.id)
        assert c is not None
        adapter = isvc.build_adapter(c)
        res = await adapter.test_connection()
        assert not res.ok and "not running" in res.checks[0].detail  # no receiver heartbeat
        db.add(SystemSetting(key=status.KEY, value={"heartbeat": utcnow().isoformat()}))
        await db.commit()
        res = await adapter.test_connection()
        details = {ch.key: ch.detail for ch in res.checks}
        assert res.ok and "not generated" in details["feed_credentials"]
        assert details["feed_pull"] == "not pulled yet"
