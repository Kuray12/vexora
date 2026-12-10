"""Integration tests: RBAC enforcement, escalation guards, user & role admin."""

from __future__ import annotations

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import PASSWORD, SYSTEM, login, make_user, role_id
from vexora.core.audit.models import AuditLog
from vexora.db.session import get_sessionmaker


async def test_viewer_cannot_read_or_manage_users(client: AsyncClient) -> None:
    v = await make_user("viewer")
    await login(client, v)
    r = await client.get("/api/v1/users")
    assert r.status_code == 403 and r.json()["error"]["details"]["missing"] == ["users.read"]
    r = await client.post(
        "/api/v1/users",
        json={"email": "x@test.vexora.invalid", "username": "xxx", "full_name": "X"},
    )
    assert r.status_code == 403
    async with get_sessionmaker()() as db:
        assert await db.scalar(
            select(AuditLog.id).where(
                AuditLog.action == "access.denied", AuditLog.actor_user_id == v.id
            )
        )


async def test_auditor_reads_but_cannot_manage(client: AsyncClient) -> None:
    await login(client, await make_user("auditor"))
    assert (await client.get("/api/v1/users")).status_code == 200
    assert (await client.get("/api/v1/roles")).status_code == 200
    r = await client.post("/api/v1/roles", json={"name": "Nope role", "permissions": []})
    assert r.status_code == 403


async def test_admin_creates_user_with_temporary_password(app, client: AsyncClient) -> None:  # type: ignore[no-untyped-def]
    await login(client, await make_user("administrator"))
    r = await client.post(
        "/api/v1/users",
        json={
            "email": "New.Analyst@Test.Vexora.Invalid",
            "username": "new_analyst_1",
            "full_name": "New Analyst",
            "role_ids": [str(await role_id("soc_analyst_l1"))],
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["user"]["email"] == "new.analyst@test.vexora.invalid"
    assert body["user"]["must_change_password"] is True
    assert [x["key"] for x in body["user"]["roles"]] == ["soc_analyst_l1"]
    temp = body["temporary_password"]

    dup = await client.post(
        "/api/v1/users",
        json={"email": "new.analyst@test.vexora.invalid", "username": "other", "full_name": "Dup"},
    )
    assert dup.status_code == 409

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c2:
        r = await c2.post(
            "/api/v1/auth/login", json={"identifier": "new_analyst_1", "password": temp}
        )
        assert r.status_code == 200
        me = (await c2.get("/api/v1/auth/me")).json()
        assert me["restrictions"] == ["password_change_required"]

    # The temporary password never appears in the audit log.
    async with get_sessionmaker()() as db:
        details = (
            await db.scalars(
                select(AuditLog.details).where(AuditLog.resource_id == body["user"]["id"])
            )
        ).all()
        assert details and all(temp not in str(d) for d in details)


async def test_grant_ceiling_admin_cannot_assign_super_admin(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    r = await client.post(
        "/api/v1/users",
        json={
            "email": "esc@test.vexora.invalid",
            "username": "esc_user",
            "full_name": "Esc",
            "role_ids": [str(await role_id("super_admin"))],
        },
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "grant_ceiling"

    target = await make_user("viewer")
    r = await client.put(
        f"/api/v1/users/{target.id}/roles", json={"role_ids": [str(await role_id("soc_manager"))]}
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "grant_ceiling"


async def test_target_ceiling_admin_cannot_take_over_super_admin(client: AsyncClient) -> None:
    sa = await make_user("super_admin")
    await login(client, await make_user("administrator"))
    for method, path, body in (
        ("post", f"/api/v1/users/{sa.id}/reset-password", None),
        ("post", f"/api/v1/users/{sa.id}/reset-mfa", None),
        ("put", f"/api/v1/users/{sa.id}/active", {"is_active": False}),
        ("patch", f"/api/v1/users/{sa.id}", {"email": "hijack@test.vexora.invalid"}),
    ):
        r = await client.request(method.upper(), path, json=body)
        assert r.status_code == 403, (path, r.text)
        assert r.json()["error"]["code"] == "target_ceiling"


async def test_no_self_role_change_or_self_disable(client: AsyncClient) -> None:
    me = await make_user("super_admin")
    await login(client, me)
    r = await client.put(f"/api/v1/users/{me.id}/roles", json={"role_ids": []})
    assert r.status_code == 403 and r.json()["error"]["code"] == "self_modification"
    r = await client.put(f"/api/v1/users/{me.id}/active", json={"is_active": False})
    assert r.status_code == 403


async def test_disable_revokes_sessions_and_reset_password(app, client: AsyncClient) -> None:  # type: ignore[no-untyped-def]
    target = await make_user("soc_analyst_l1")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as tc:
        await login(tc, target)
        await login(client, await make_user("administrator"))
        r = await client.put(f"/api/v1/users/{target.id}/active", json={"is_active": False})
        assert r.status_code == 200 and r.json()["is_active"] is False
        assert (await tc.get("/api/v1/auth/me")).status_code == 401

        r = await client.put(f"/api/v1/users/{target.id}/active", json={"is_active": True})
        assert r.status_code == 200
        r = await client.post(f"/api/v1/users/{target.id}/reset-password")
        temp = r.json()["temporary_password"]
        tc.cookies.clear()
        bad = await tc.post(
            "/api/v1/auth/login", json={"identifier": target.email, "password": PASSWORD}
        )
        assert bad.status_code == 401
        ok = await tc.post(
            "/api/v1/auth/login", json={"identifier": target.email, "password": temp}
        )
        assert ok.status_code == 200


async def test_last_super_admin_guard() -> None:
    import pytest
    from sqlalchemy import update

    from vexora.api.errors import Conflict
    from vexora.core.identity import user_service
    from vexora.core.identity.models import User
    from vexora.core.rbac.models import Role, UserRole

    only = await make_user("super_admin")
    async with get_sessionmaker()() as db:
        sa_role = await db.scalar(select(Role.id).where(Role.key == "super_admin"))
        others = select(UserRole.user_id).where(UserRole.role_id == sa_role)
        await db.execute(
            update(User).where(User.id.in_(others), User.id != only.id).values(is_active=False)
        )
        await db.commit()
    # SYSTEM actor (no user id) bypasses the self-modification rule, isolating this guard.
    for op in ("disable", "demote"):
        async with get_sessionmaker()() as db:
            target = await user_service.get_user(db, only.id)
            with pytest.raises(Conflict) as exc:
                if op == "disable":
                    await user_service.set_active(db, SYSTEM, target, False)
                else:
                    await user_service.set_roles(db, SYSTEM, target, [])
            assert exc.value.code == "last_super_admin"


async def test_user_list_filters_and_pagination(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    r = await client.get("/api/v1/users", params={"page_size": 2, "page": 1})
    body = r.json()
    assert r.status_code == 200 and len(body["items"]) <= 2 and body["total"] >= 2
    target = await make_user("threat_hunter")
    r = await client.get("/api/v1/users", params={"q": target.username})
    assert [u["id"] for u in r.json()["items"]] == [str(target.id)]
    r = await client.get("/api/v1/users", params={"role_id": str(await role_id("threat_hunter"))})
    assert str(target.id) in [u["id"] for u in r.json()["items"]]
    assert (await client.get("/api/v1/users", params={"page_size": 500})).status_code == 422


# ----------------------------------------------------------------------------- roles


async def test_system_roles_are_read_only(client: AsyncClient) -> None:
    await login(client, await make_user("super_admin"))
    vid = await role_id("viewer")
    r = await client.patch(
        f"/api/v1/roles/{vid}", json={"permissions": ["dashboard.read", "audit.read"]}
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "system_role"
    assert (await client.delete(f"/api/v1/roles/{vid}")).status_code == 403


async def test_custom_role_lifecycle(app, client: AsyncClient) -> None:  # type: ignore[no-untyped-def]
    await login(client, await make_user("administrator"))
    r = await client.post(
        "/api/v1/roles",
        json={
            "name": "Shift Lead Test",
            "description": "test role",
            "permissions": ["dashboard.read", "audit.read"],
        },
    )
    assert r.status_code == 201, r.text
    role = r.json()
    assert role["key"].startswith("custom_") and role["is_system"] is False

    assert (await client.post("/api/v1/roles", json={"name": "shift lead test"})).status_code == 409
    bad = await client.post("/api/v1/roles", json={"name": "Bad codes", "permissions": ["nope.x"]})
    assert bad.status_code == 422

    member = await make_user("viewer")
    r = await client.put(f"/api/v1/users/{member.id}/roles", json={"role_ids": [role["id"]]})
    assert r.status_code == 200
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as mc:
        await login(mc, member)
        assert (await mc.get("/api/v1/audit/logs")).status_code == 200
        # Disabling the role takes effect on the existing session immediately.
        r = await client.patch(f"/api/v1/roles/{role['id']}", json={"is_active": False})
        assert r.status_code == 200
        assert (await mc.get("/api/v1/audit/logs")).status_code == 403

    assert (await client.delete(f"/api/v1/roles/{role['id']}")).status_code == 409  # in use
    await client.put(f"/api/v1/users/{member.id}/roles", json={"role_ids": []})
    assert (await client.delete(f"/api/v1/roles/{role['id']}")).status_code == 204


async def test_role_grant_ceiling_and_clone(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    r = await client.post(
        "/api/v1/roles", json={"name": "Sneaky", "permissions": ["response.approve"]}
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "grant_ceiling"
    # Cloning a role whose permissions exceed the actor's is also blocked.
    r = await client.post(
        f"/api/v1/roles/{await role_id('soc_manager')}/clone", json={"name": "Mgr copy"}
    )
    assert r.status_code == 403
    r = await client.post(
        f"/api/v1/roles/{await role_id('viewer')}/clone", json={"name": "Viewer copy"}
    )
    assert r.status_code == 201 and r.json()["permissions"] == ["dashboard.read"]


async def test_permissions_catalogue(client: AsyncClient) -> None:
    await login(client, await make_user("auditor"))
    perms = (await client.get("/api/v1/permissions")).json()
    codes = {p["code"]: p for p in perms}
    assert codes["users.manage"]["enforced_from_phase"] == 1
    assert codes["incidents.read"]["enforced_from_phase"] == 6


async def test_privileged_ceiling_admin_onboards_analysts_but_not_approvers(
    client: AsyncClient,
) -> None:
    await login(client, await make_user("administrator"))
    # Non-privileged SOC roles can be assigned by an Administrator.
    target = await make_user("viewer")
    r = await client.put(
        f"/api/v1/users/{target.id}/roles",
        json={"role_ids": [str(await role_id("soc_analyst_l1"))]},
    )
    assert r.status_code == 200, r.text
    assert (await client.post(f"/api/v1/users/{target.id}/reset-password")).status_code == 200
    # Approvers (response.approve) are out of reach: no credential reset, no assignment.
    approver = await make_user("soc_analyst_l2")
    r = await client.post(f"/api/v1/users/{approver.id}/reset-password")
    assert r.status_code == 403 and r.json()["error"]["code"] == "target_ceiling"
    r = await client.put(
        f"/api/v1/users/{target.id}/roles",
        json={"role_ids": [str(await role_id("soc_analyst_l2"))]},
    )
    assert r.status_code == 403 and r.json()["error"]["details"]["missing"] == ["response.approve"]
