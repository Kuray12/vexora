"""Response guards hold for aliases of the protected object (audit F07, NV05).

- identity protected_users is checked against every identifier the IdP resolves;
- protected_networks treats ::ffff:a.b.c.d as a.b.c.d, and the feed serves canonical addresses.
"""

from __future__ import annotations

import uuid

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from tests.test_blocklist_feed import _actor, _basic, feed_fw  # noqa: F401  (fixture)
from tests.test_identity_response import graph
from vexora.api.errors import ValidationFailed
from vexora.automation.response import adapters as ad
from vexora.automation.response import service
from vexora.automation.response.capabilities import CAPABILITIES, in_networks, validate_target
from vexora.automation.response.feed.models import BlocklistEntry
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors.base import ConnectorError

GUID = "0b9f6a3e-1111-4222-8333-444455556666"


async def test_entra_guard_checks_resolved_identity() -> None:
    bg = {
        "id": GUID,
        "userPrincipalName": "BreakGlass@Corp.example",
        "mail": "bg-alias@corp.example",
        "accountEnabled": True,
    }
    tr, seen = graph({GUID: bg, "bg-short@corp.example": bg})
    for protected in ("breakglass@corp.example", "BG-ALIAS@*", GUID.upper()):
        e = ad.EntraID(
            tenant_id="example.onmicrosoft.com",
            client_id="cid-123456",
            client_secret="s" * 10,
            protected_users=protected,
            transport=tr,
        )
        for target in (GUID, "bg-short@corp.example"):
            for cap in ("identity.disable_user", "identity.revoke_sessions"):
                with pytest.raises(ConnectorError, match="protected"):
                    await e.plan(cap, target, {})
        await e.aclose()
    assert any("mail" in str(r.url) for r in seen if "/users/" in str(r.url))
    assert not any(r.method in ("PATCH", "POST") and "/users/" in str(r.url) for r in seen)


async def test_okta_guard_checks_resolved_identity() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path.startswith("/api/v1/users/"):
            return httpx.Response(
                200,
                json={
                    "id": "00uBREAK",
                    "status": "ACTIVE",
                    "profile": {
                        "login": "breakglass@corp.example",
                        "email": "secops-bg@corp.example",
                    },
                },
            )
        raise AssertionError(f"unexpected call {req.method} {req.url}")

    for protected in ("breakglass@corp.example", "secops-bg@*", "00ubreak"):
        o = ad.Okta(
            url="https://example.okta.com",
            api_token="tok-12345678",
            protected_users=protected,
            transport=httpx.MockTransport(h),
        )
        for target in ("breakglass", "00uBREAK"):
            for cap in ("identity.disable_user", "identity.revoke_sessions"):
                with pytest.raises(ConnectorError, match="protected"):
                    await o.plan(cap, target, {})
        await o.aclose()


def test_ipv4_mapped_targets_are_canonical() -> None:
    cap = CAPABILITIES["network.block_ip"]
    assert validate_target(cap, "::ffff:8.8.8.8", {})[0] == "8.8.8.8"
    assert validate_target(cap, "::FFFF:10.1.2.3", {"allow_internal": True})[0] == "10.1.2.3"
    with pytest.raises(ValidationFailed, match="internal"):
        validate_target(cap, "::ffff:10.1.2.3", {})
    for reserved in ("::ffff:127.0.0.1", "64:ff9b::808:808", "::808:808"):
        with pytest.raises(ValidationFailed):
            validate_target(cap, reserved, {"allow_internal": True})
    assert in_networks("::ffff:10.1.2.3", "10.0.0.0/8")
    assert in_networks("::ffff:8.8.8.8", "8.8.8.8/32")
    assert not in_networks("::ffff:8.8.4.4", "8.8.8.8/32")
    assert validate_target(CAPABILITIES["network.unblock_ip"], "::ffff:8.8.8.8", {})[0] == (
        "8.8.8.8"
    )


async def test_protected_networks_refuse_mapped_form_and_feed_is_canonical(app, feed_fw) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    # feed_fw protects 45.33.40.0/24
    req_user, approver = await make_user("soc_analyst_l2"), await make_user("soc_manager")
    async with get_sessionmaker()() as db:
        for target in ("45.33.40.7", "::ffff:45.33.40.7", "::FFFF:2d21:2807"):
            with pytest.raises(ValidationFailed, match="never block"):
                await service.request(
                    db,
                    _actor(req_user),
                    capability="network.block_ip",
                    connector_id=feed_fw.id,
                    target=target,
                    params={},
                    reason="protected range",
                )
        a = await service.request(
            db,
            _actor(req_user),
            capability="network.block_ip",
            connector_id=feed_fw.id,
            target="::ffff:45.33.32.51",
            params={},
            reason="mapped form of a public address",
        )
        assert a.target == "45.33.32.51"
        assert a.plan["calls"][0]["value"] == "45.33.32.51"
        await service.review(db, _actor(approver), a, "approve", "ok", {"response.approve"})
        a = await service.execute(db, _actor(approver), a.id, {"response.execute"})
        assert a.status == "succeeded", a.error
        # legacy rows written before the fix: a mapped protected one and a mapped duplicate
        for v in ("::ffff:45.33.40.9", "::ffff:45.33.32.51", "::ffff:198.51.100.200"):
            db.add(BlocklistEntry(id=uuid.uuid4(), connector_id=feed_fw.id, value=v))
        await db.commit()

    url = f"/api/v1/feeds/{feed_fw.id}/blocklist.txt"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as http:
        await login(http, await make_user("administrator"))
        tok_url = f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token"
        token = (await http.post(tok_url)).json()["token"]
        r = await http.get(url, headers=_basic(token))
        assert r.status_code == 200, r.text
        lines = r.text.splitlines()
        assert sorted(lines) == ["198.51.100.200", "45.33.32.51"], lines
        assert not any("ffff" in x for x in lines)

    # unblocking the IPv4 form also withdraws the legacy mapped row
    async with get_sessionmaker()() as db:
        u = await service.request(
            db,
            _actor(req_user),
            capability="network.unblock_ip",
            connector_id=feed_fw.id,
            target="198.51.100.200",
            params={},
            reason="lift the block",
        )
        if u.status != "succeeded":
            if u.status == "requested":
                await service.review(db, _actor(approver), u, "approve", "ok", {"response.approve"})
            u = await service.execute(db, _actor(approver), u.id, {"response.execute"})
        assert u.status == "succeeded", u.error
        from sqlalchemy import select

        left = (
            await db.scalars(
                select(BlocklistEntry.value).where(BlocklistEntry.connector_id == feed_fw.id)
            )
        ).all()
        assert "::ffff:198.51.100.200" not in left and "198.51.100.200" not in left
        await db.execute(delete(BlocklistEntry).where(BlocklistEntry.connector_id == feed_fw.id))
        await db.commit()
