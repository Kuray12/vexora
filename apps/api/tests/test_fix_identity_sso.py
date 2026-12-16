"""Regression tests: IdP administration needs full privilege, and e-mail matching is strict.

F02 (idp-config-bypasses-grant-and-target-ceiling) and NV06 (email-match-accepts-absent-
email_verified).
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from tests.conftest import login, make_user
from tests.test_sso_oidc import FakeIdP, _client, _provider, _sso, idp  # noqa: F401
from vexora.api.context import Actor
from vexora.api.errors import PermissionDenied
from vexora.core.identity import sso_router
from vexora.core.identity.models import User, UserIdentity
from vexora.db.session import get_sessionmaker


async def test_idp_admin_needs_every_privileged_permission(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as adm:
        await login(sup, await make_user("super_admin"))
        await login(adm, await make_user("administrator"))  # settings.manage, not all privileged
        p = await _provider(sup)
        body = {
            "key": f"kc-{uuid.uuid4().hex[:6]}",
            "display_name": "Evil",
            "issuer": "https://203.0.113.10/realms/evil",
            "client_id": "x",
        }
        assert (await adm.post("/api/v1/identity-providers", json=body)).status_code == 403
        pid = p["id"]
        r = await adm.patch(f"/api/v1/identity-providers/{pid}", json={"link_existing": True})
        assert r.status_code == 403
        assert (await adm.post(f"/api/v1/identity-providers/{pid}/test")).status_code == 403
        # disabling stays possible (kill switch); enabling is not
        r = await adm.post(f"/api/v1/identity-providers/{pid}/enabled", json={"enabled": False})
        assert r.status_code == 200
        r = await adm.post(f"/api/v1/identity-providers/{pid}/enabled", json={"enabled": True})
        assert r.status_code == 403
        assert (await adm.delete(f"/api/v1/identity-providers/{pid}")).status_code == 403
        # the list is still readable with settings.read
        assert (await adm.get("/api/v1/identity-providers")).status_code == 200
        assert (await sup.delete(f"/api/v1/identity-providers/{pid}")).status_code == 204


async def test_role_mapping_applies_grant_ceiling(db) -> None:  # type: ignore[no-untyped-def]
    weak = Actor(user_id=None, label="t", permissions=frozenset({"settings.manage"}))
    with pytest.raises(PermissionDenied) as exc:
        await sso_router._validate_mapping(db, weak, {"admins": ["administrator"]})
    assert exc.value.code == "grant_ceiling"
    assert await sso_router._validate_mapping(db, weak, {"all": ["viewer"]}) == {"all": ["viewer"]}


async def test_link_existing_never_links_privileged_accounts(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as c:
        await login(sup, await make_user("super_admin"))
        p = await _provider(sup, auto_create=False, link_existing=True)
        for role in ("super_admin", "administrator"):
            victim = await make_user(role)
            idp.claims = {
                "sub": f"s-{uuid.uuid4().hex}",
                "email": victim.email,
                "email_verified": True,
                "groups": ["soc-l1"],
            }
            c.cookies.clear()
            r = await _sso(c, idp, p["key"])
            assert r.headers["location"] == "/login?sso_error=local_account", role
            async with get_sessionmaker()() as db:
                u = await db.get(User, victim.id)
                assert u is not None and u.auth_source == "local" and u.password_hash
                assert (
                    await db.scalar(select(UserIdentity).where(UserIdentity.user_id == victim.id))
                ) is None


async def test_email_match_requires_email_verified_true(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as c:
        await login(sup, await make_user("super_admin"))
        p = await _provider(sup)  # auto_create on
        for verified in (None, "true", False):
            email = f"ev-{uuid.uuid4().hex[:6]}@corp.example.test"
            idp.claims = {"sub": f"s-{uuid.uuid4().hex}", "email": email, "groups": ["soc-l1"]}
            if verified is not None:
                idp.claims["email_verified"] = verified
            c.cookies.clear()
            r = await _sso(c, idp, p["key"])
            assert r.headers["location"] == "/login?sso_error=no_account", verified
            async with get_sessionmaker()() as db:
                assert await db.scalar(select(User.id).where(User.email == email)) is None


async def test_account_from_one_provider_is_not_linked_to_another(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as c:
        await login(sup, await make_user("super_admin"))
        a = await _provider(sup)  # auto_create on
        b = await _provider(sup, auto_create=False)
        email = f"x-{uuid.uuid4().hex[:6]}@corp.example.test"
        idp.claims = {
            "sub": "a-subject",
            "email": email,
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, a["key"])).headers["location"] == "/alerts"
        idp.claims["sub"] = f"b-{uuid.uuid4().hex}"
        c.cookies.clear()
        r = await _sso(c, idp, b["key"])
        assert r.headers["location"] == "/login?sso_error=invalid"
        async with get_sessionmaker()() as db:
            uid = await db.scalar(select(User.id).where(User.email == email))
            links = (
                await db.scalars(
                    select(UserIdentity.provider_id).where(UserIdentity.user_id == uid)
                )
            ).all()
            assert [str(x) for x in links] == [str(a["id"])]
