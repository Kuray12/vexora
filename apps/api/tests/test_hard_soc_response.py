"""Hardening: response approvals are row-locked (H09), bound to the connector endpoint and
credential version (H10), and re-checked against protected ranges/accounts at execution (H12);
Velociraptor targets resolve only by exact host name or client id (H11). Mock vendors only."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import delete

from tests.conftest import make_user
from tests.test_response import FW, _actor, firewall  # noqa: F401 (fixture)
from vexora.api.errors import Conflict
from vexora.automation.forensics.velociraptor import Velociraptor
from vexora.automation.response import service
from vexora.automation.response.models import ResponseAction
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector

APPROVE, EXECUTE = {"response.approve"}, {"response.execute"}


async def _requested(db: Any, connector: Connector, who: Any, target: str) -> ResponseAction:
    return await service.request(
        db,
        _actor(who),
        capability="network.block_ip",
        connector_id=connector.id,
        target=target,
        params={},
        reason="hardening test",
    )


# ------------------------------------------------------------------ H09 row lock


async def test_review_and_cancel_reread_the_locked_row(firewall) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    req, boss = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    sm = get_sessionmaker()
    async with sm() as db:
        a = await _requested(db, firewall, req, "45.33.32.60")
        aid = a.id
    async with sm() as stale, sm() as other:
        seen = await stale.get(ResponseAction, aid)
        assert seen is not None and seen.status == "requested"
        # another reviewer cancels in between; the first reviewer's object is stale
        await service.cancel(other, _actor(boss), await other.get(ResponseAction, aid), APPROVE)
        with pytest.raises(Conflict, match="cancelled"):
            await service.review(stale, _actor(boss), seen, "approve", "ok", APPROVE)
    async with sm() as db:
        assert (await db.get(ResponseAction, aid)).status == "cancelled"  # type: ignore[union-attr]

    async with sm() as db:
        b = await _requested(db, firewall, req, "45.33.32.61")
        bid = b.id
    async with sm() as stale, sm() as other:
        seen = await stale.get(ResponseAction, bid)
        await service.review(
            other, _actor(boss), await other.get(ResponseAction, bid), "reject", "no", APPROVE
        )
        with pytest.raises(Conflict, match="rejected"):  # a cancel cannot overwrite a rejection
            await service.cancel(stale, _actor(req), seen, set())
    async with sm() as db:
        assert (await db.get(ResponseAction, bid)).status == "rejected"  # type: ignore[union-attr]


# ------------------------------------------------------------------ H10 endpoint binding


async def test_credential_rotation_invalidates_the_approval(firewall) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    req, boss = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        a = await _requested(db, firewall, req, "45.33.32.62")
        c = await db.get(Connector, firewall.id)
        assert a.plan_sha256 == service.bound_digest(ad_plan(a), c)
        assert a.plan_sha256 != ad_plan(a).digest()  # not the bare request digest any more
        await service.review(db, _actor(boss), a, "approve", "ok", APPROVE)
        FW.calls.clear()
        spec = vendors.get("fortinet", "fortigate")
        c.credentials_encrypted = isvc._encrypt_credentials(
            spec.credentials_model(api_token="n" * 20)
        )
        c.credentials_updated_at = utcnow()
        await db.commit()
        a = await service.execute(db, _actor(boss), a.id, EXECUTE)
        assert a.status == "failed" and "credentials changed" in (a.error or "")
        assert not FW.sent("POST", "/api/v2/cmdb/firewall/address")


async def test_url_change_invalidates_the_approval(firewall) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    req, boss = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        a = await _requested(db, firewall, req, "45.33.32.63")
        await service.review(db, _actor(boss), a, "approve", "ok", APPROVE)
        c = await db.get(Connector, firewall.id)
        c.config = {**c.config, "url": "https://fgt-new.example"}
        await db.commit()
        FW.calls.clear()
        a = await service.execute(db, _actor(boss), a.id, EXECUTE)
        assert a.status == "failed" and "URL" in (a.error or "")
        assert not FW.sent("POST", "/api/v2/cmdb/firewall/address")


def test_binding_carries_no_secret() -> None:
    c = Connector(
        id=uuid.uuid4(),
        name="x",
        kind="network",
        vendor="fortinet",
        product="fortigate",
        config={"url": "https://a.example"},
        credentials_encrypted="CIPHERTEXT-SECRET",
        credentials_updated_at=None,
    )
    b = service.endpoint_binding(c)
    assert "CIPHERTEXT-SECRET" not in str(b) and b["url"] == "https://a.example"


def ad_plan(a: ResponseAction) -> Any:
    from vexora.automation.response.adapters import Plan

    return Plan(**a.plan)


# ------------------------------------------------------------------ H12 protected at execution


async def test_range_protected_after_approval_is_not_blocked(firewall) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    req, boss = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        a = await _requested(db, firewall, req, "45.33.32.64")
        await service.review(db, _actor(boss), a, "approve", "ok", APPROVE)
        c = await db.get(Connector, firewall.id)
        c.config = {**c.config, "protected_networks": "45.33.40.0/24, 45.33.32.0/24"}
        await db.commit()
        FW.calls.clear()
        a = await service.execute(db, _actor(boss), a.id, EXECUTE)
        assert a.status == "failed" and "never block" in (a.error or "")
        assert not FW.sent("POST", "/api/v2/cmdb/firewall/address")
        # and a still-pending request on the new range cannot be approved either
        b = await _requested(db, firewall, req, "45.33.33.5")
        c.config = {**c.config, "protected_networks": "45.33.33.0/24"}
        await db.commit()
        with pytest.raises(Conflict, match="never block"):
            await service.review(db, _actor(boss), b, "approve", "ok", APPROVE)


@pytest.fixture
async def okta(monkeypatch) -> Any:  # type: ignore[no-untyped-def]
    sent: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        sent.append(req)
        if req.method == "GET" and req.url.path.startswith("/api/v1/users/"):
            prof = {"login": "ops.lead@example.com"}
            return httpx.Response(200, json={"id": "00u7", "status": "ACTIVE", "profile": prof})
        return httpx.Response(200, json={})

    orig = isvc.build_adapter
    monkeypatch.setattr(
        isvc, "build_adapter", lambda c, **kw: orig(c, transport=httpx.MockTransport(h))
    )
    spec = vendors.get("okta", "workforce-identity")
    async with get_sessionmaker()() as db:
        c = Connector(
            id=uuid.uuid4(),
            name=f"Okta {uuid.uuid4().hex[:4]}",
            kind="identity",
            vendor="okta",
            product="workforce-identity",
            enabled=True,
            config=spec.config_model(
                url="https://example.okta.com", protected_users=""
            ).model_dump(),
            sync_interval_seconds=3600,
            credentials_encrypted=isvc._encrypt_credentials(
                spec.credentials_model(api_token="tok-12345678")
            ),
            last_test_result={"ok": True, "checks": []},
            health="healthy",
        )
        db.add(c)
        await db.commit()
    yield c, sent
    async with get_sessionmaker()() as db:
        await db.execute(delete(ResponseAction).where(ResponseAction.connector_id == c.id))
        await db.execute(delete(Connector).where(Connector.id == c.id))
        await db.commit()


async def test_account_protected_after_approval_is_not_disabled(okta) -> None:  # type: ignore[no-untyped-def]
    c, sent = okta
    req, boss = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        a = await service.request(
            db,
            _actor(req),
            capability="identity.disable_user",
            connector_id=c.id,
            target="ops.lead@example.com",
            params={},
            reason="hardening test",
        )
        await service.review(db, _actor(boss), a, "approve", "ok", APPROVE)
        conn = await db.get(Connector, c.id)
        conn.config = {**conn.config, "protected_users": "ops.*@example.com"}
        await db.commit()
        sent.clear()
        a = await service.execute(db, _actor(boss), a.id, EXECUTE)
        assert a.status == "failed" and "protected" in (a.error or "")
        assert not [r for r in sent if r.method != "GET"]


# ------------------------------------------------------------------ H11 Velociraptor exact match


def _velo(rows: list[dict[str, Any]]) -> tuple[Velociraptor, list[Any]]:
    v = Velociraptor.__new__(Velociraptor)
    seen: list[Any] = []

    async def q(statements: list[tuple[str, str]], env: dict[str, str]) -> list[dict[str, Any]]:
        seen.append((statements[-1][1], env))
        return rows  # the server's 'host:' search is fuzzy: it returns near matches too

    v.query = q  # type: ignore[method-assign]
    return v, seen


async def test_velociraptor_requires_exact_host_or_client_id() -> None:
    near = [{"client_id": "C.0123456789abcdef", "hostname": "web01", "os": "linux"}]
    v, _ = _velo(near)
    with pytest.raises(ConnectorError, match="exactly"):
        await v._client("web")  # a single fuzzy row is not a match any more
    v, _ = _velo([*near, {"client_id": "C.00000000000000aa", "hostname": "WEB", "os": "linux"}])
    assert (await v._client("web"))["client_id"] == "C.00000000000000aa"
    v, seen = _velo(near)
    assert (await v._client("C.0123456789abcdef"))["hostname"] == "web01"
    assert "client_id=Host" in seen[0][0] and seen[0][1] == {"Host": "C.0123456789abcdef"}
