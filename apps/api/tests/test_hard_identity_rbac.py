"""Hardening: target ceiling over disabled roles, Super-Admin-equivalent roles in SSO mappings,
the Administrator role description (H20, H21, H22)."""

from __future__ import annotations

import uuid

import pytest

from tests.conftest import SYSTEM, make_user
from vexora.api.context import Actor
from vexora.api.errors import PermissionDenied, ValidationFailed
from vexora.core.identity import sso, sso_router, user_service
from vexora.core.identity.models import IdentityProvider
from vexora.core.rbac import service as rbac
from vexora.core.rbac.models import UserRole
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES, SYSTEM_ROLES
from vexora.db.session import get_sessionmaker

ADMIN_PERMS = next(r.permissions for r in SYSTEM_ROLES if r.key == "administrator")


def _admin() -> Actor:
    return Actor(user_id=uuid.uuid4(), label="admin", permissions=ADMIN_PERMS)


async def test_target_ceiling_counts_disabled_roles() -> None:
    assert "response.execute" not in ADMIN_PERMS
    target = await make_user("viewer")
    async with get_sessionmaker()() as db:
        role = await rbac.create_role(
            db,
            SYSTEM,
            name=f"Responder {uuid.uuid4().hex[:6]}",
            description="",
            permissions=["response.execute", "alerts.read"],
        )
        db.add(UserRole(user_id=target.id, role_id=role.id, assigned_by_id=None))
        await db.commit()
        await rbac.update_role(db, SYSTEM, role, is_active=False)
        assert "response.execute" not in await rbac.effective_permissions(db, target.id)
        assert "response.execute" in await rbac.assigned_permissions(db, target.id)
        user = await user_service.get_user(db, target.id)
        for op in (user_service.reset_password, user_service.reset_mfa):
            with pytest.raises(PermissionDenied) as exc:
                await op(db, _admin(), user)
            assert exc.value.code == "target_ceiling"


async def test_administrator_still_onboards_analysts() -> None:
    target = await make_user("soc_analyst_l1")
    async with get_sessionmaker()() as db:
        user = await user_service.get_user(db, target.id)
        assert await user_service.reset_password(db, _admin(), user)


async def test_super_admin_equivalent_roles_cannot_be_mapped(db) -> None:  # type: ignore[no-untyped-def]
    role = await rbac.create_role(
        db,
        SYSTEM,
        name=f"Root clone {uuid.uuid4().hex[:6]}",
        description="",
        permissions=sorted(PRIVILEGED_PERMISSION_CODES),
    )
    # even an actor holding every permission cannot map it
    with pytest.raises(ValidationFailed) as exc:
        await sso_router._validate_mapping(db, SYSTEM, {"admins": [role.key]})
    assert "privileged" in exc.value.message
    with pytest.raises(ValidationFailed):
        await sso_router._validate_mapping(db, SYSTEM, {"$options": ["viewer"]})
    # a role widened after it was mapped is ignored at sign-in
    p = IdentityProvider(key="x", role_mapping={"admins": [role.key], "all": ["viewer"]})
    wanted, managed = await sso._roles_for(db, p, ["admins", "all"])
    assert role.id not in wanted | managed and len(wanted) == 1


def test_administrator_description_is_accurate() -> None:
    admin = next(r for r in SYSTEM_ROLES if r.key == "administrator")
    assert "No SOC data access" not in admin.description
    assert "SOC users" in admin.description
