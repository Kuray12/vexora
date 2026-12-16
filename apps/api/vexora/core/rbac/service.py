"""Roles, permissions, registry synchronisation and escalation guards."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.rbac.models import Permission, Role, RolePermission, UserRole
from vexora.core.rbac.registry import (
    ALL_PERMISSION_CODES,
    PERMISSIONS,
    PRIVILEGED_PERMISSION_CODES,
    SUPER_ADMIN,
    SYSTEM_ROLE_KEYS,
    SYSTEM_ROLES,
)

# --------------------------------------------------------------------------- #
# Registry sync
# --------------------------------------------------------------------------- #


async def sync_registry(db: AsyncSession) -> dict[str, int]:
    """Make permissions and system roles in the DB match the code registry.

    Idempotent. Custom roles keep their permissions, except codes that no
    longer exist (removed through the FK cascade).
    """
    existing = {p.code: p for p in (await db.scalars(select(Permission))).all()}
    for p in PERMISSIONS:
        row = existing.get(p.code)
        if row is None:
            db.add(Permission(code=p.code, category=p.category, description=p.description))
        else:
            row.category, row.description = p.category, p.description
    obsolete = set(existing) - ALL_PERMISSION_CODES
    if obsolete:
        await db.execute(delete(Permission).where(Permission.code.in_(obsolete)))
    await db.flush()

    roles = {r.key: r for r in (await db.scalars(select(Role))).all()}
    for rd in SYSTEM_ROLES:
        role = roles.get(rd.key)
        if role is None:
            role = Role(
                key=rd.key,
                name=rd.name,
                description=rd.description,
                is_system=True,
                permission_links=[],
            )
            db.add(role)
            await db.flush()
        else:
            role.name, role.description = rd.name, rd.description
            role.is_system, role.is_active = True, True
        await _set_permissions(db, role, rd.permissions)
    await db.flush()
    return {"permissions": len(PERMISSIONS), "system_roles": len(SYSTEM_ROLES)}


async def _set_permissions(db: AsyncSession, role: Role, codes: Iterable[str]) -> None:
    wanted = set(codes)
    current = role.permission_codes
    for link in list(role.permission_links):
        if link.permission_code not in wanted:
            role.permission_links.remove(link)
    for code in sorted(wanted - current):
        role.permission_links.append(RolePermission(role_id=role.id, permission_code=code))


# --------------------------------------------------------------------------- #
# Queries
# --------------------------------------------------------------------------- #


async def effective_permissions(db: AsyncSession, user_id: uuid.UUID) -> frozenset[str]:
    rows = await db.scalars(
        select(RolePermission.permission_code)
        .join(Role, Role.id == RolePermission.role_id)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id, Role.is_active.is_(True))
        .distinct()
    )
    return frozenset(rows.all())


async def assigned_permissions(db: AsyncSession, user_id: uuid.UUID) -> frozenset[str]:
    """Permissions of every role assigned to the user, disabled roles included.

    Use it for guards about what an account *could* hold (target ceiling, linking by e-mail):
    a disabled role can be re-enabled by another administrator at any time.
    """
    rows = await db.scalars(
        select(RolePermission.permission_code)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user_id)
        .distinct()
    )
    return frozenset(rows.all())


async def count_active_super_admins(db: AsyncSession, *, excluding: uuid.UUID | None = None) -> int:
    from vexora.core.identity.models import User

    stmt = (
        select(func.count(func.distinct(User.id)))
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(Role.key == SUPER_ADMIN, User.is_active.is_(True))
    )
    if excluding:
        stmt = stmt.where(User.id != excluding)
    return int(await db.scalar(stmt) or 0)


async def list_roles(db: AsyncSession) -> list[tuple[Role, int]]:
    counts = dict(
        (await db.execute(select(UserRole.role_id, func.count()).group_by(UserRole.role_id))).all()
    )
    roles = (await db.scalars(select(Role).order_by(Role.is_system.desc(), Role.name))).all()
    return [(r, int(counts.get(r.id, 0))) for r in roles]


async def get_role(db: AsyncSession, role_id: uuid.UUID) -> Role:
    role = await db.get(Role, role_id)
    if role is None:
        raise NotFound("Role not found.")
    return role


async def role_user_count(db: AsyncSession, role_id: uuid.UUID) -> int:
    return int(
        await db.scalar(
            select(func.count()).select_from(UserRole).where(UserRole.role_id == role_id)
        )
        or 0
    )


async def list_permissions(db: AsyncSession) -> list[Permission]:
    return list(
        (await db.scalars(select(Permission).order_by(Permission.category, Permission.code))).all()
    )


# --------------------------------------------------------------------------- #
# Guards
# --------------------------------------------------------------------------- #


def ensure_can_grant(actor: Actor, codes: Iterable[str]) -> None:
    """Grant ceiling: nobody can hand out a privileged permission they do not hold."""
    missing = sorted((set(codes) & PRIVILEGED_PERMISSION_CODES) - actor.permissions)
    if missing:
        raise PermissionDenied(
            "You cannot grant privileged permissions you do not hold.",
            code="grant_ceiling",
            details={"missing": missing},
        )


def ensure_can_manage_target(
    actor: Actor, target_id: uuid.UUID, target_perms: frozenset[str]
) -> None:
    """Target ceiling: you may only manage accounts whose privileged permissions you hold."""
    if not (target_perms & PRIVILEGED_PERMISSION_CODES) <= actor.permissions:
        raise PermissionDenied(
            "This user holds privileged permissions you do not have; "
            "you cannot manage this account.",
            code="target_ceiling",
        )


# --------------------------------------------------------------------------- #
# Mutations
# --------------------------------------------------------------------------- #

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(name: str) -> str:
    return _SLUG_RE.sub("_", name.lower()).strip("_")[:56] or "role"


def _validate_codes(codes: Iterable[str]) -> set[str]:
    codes = set(codes)
    unknown = sorted(codes - ALL_PERMISSION_CODES)
    if unknown:
        raise ValidationFailed("Unknown permission codes.", details={"unknown": unknown})
    return codes


async def _ensure_name_free(
    db: AsyncSession, name: str, *, exclude: uuid.UUID | None = None
) -> None:
    stmt = select(Role.id).where(func.lower(Role.name) == name.lower())
    if exclude:
        stmt = stmt.where(Role.id != exclude)
    if await db.scalar(stmt):
        raise Conflict("A role with this name already exists.", code="role_name_taken")


async def create_role(
    db: AsyncSession,
    actor: Actor,
    *,
    name: str,
    description: str,
    permissions: Iterable[str],
    cloned_from: Role | None = None,
) -> Role:
    name = name.strip()
    codes = _validate_codes(permissions)
    ensure_can_grant(actor, codes)
    await _ensure_name_free(db, name)

    base = f"custom_{_slugify(name)}"
    key, n = base, 1
    while key in SYSTEM_ROLE_KEYS or await db.scalar(select(Role.id).where(Role.key == key)):
        n += 1
        key = f"{base}_{n}"

    role = Role(
        key=key,
        name=name,
        description=description.strip(),
        is_system=False,
        permission_links=[],
    )
    db.add(role)
    await db.flush()
    await _set_permissions(db, role, codes)
    audit.record(
        db,
        category="role_management",
        action="role.clone" if cloned_from else "role.create",
        actor=actor,
        resource_type="role",
        resource_id=role.id,
        details={
            "name": role.name,
            "key": role.key,
            "permissions": sorted(codes),
            **({"cloned_from": cloned_from.key} if cloned_from else {}),
        },
    )
    await db.commit()
    await db.refresh(role)
    return role


async def _actor_holds_role(db: AsyncSession, actor: Actor, role: Role) -> bool:
    if actor.user_id is None:
        return False
    return (
        await db.scalar(
            select(UserRole.role_id).where(
                UserRole.user_id == actor.user_id, UserRole.role_id == role.id
            )
        )
    ) is not None


async def update_role(
    db: AsyncSession,
    actor: Actor,
    role: Role,
    *,
    name: str | None = None,
    description: str | None = None,
    permissions: Iterable[str] | None = None,
    is_active: bool | None = None,
) -> Role:
    if role.is_system:
        raise PermissionDenied(
            "System roles are read-only. Clone the role to customise it.", code="system_role"
        )
    # You cannot edit a role that already carries more than you hold.
    ensure_can_grant(actor, role.permission_codes)
    changes: dict[str, object] = {}
    if name is not None and name.strip() != role.name:
        await _ensure_name_free(db, name.strip(), exclude=role.id)
        changes["name"] = {"before": role.name, "after": name.strip()}
        role.name = name.strip()
    if description is not None and description.strip() != role.description:
        changes["description"] = {"before": role.description, "after": description.strip()}
        role.description = description.strip()
    if permissions is not None:
        codes = _validate_codes(permissions)
        ensure_can_grant(actor, codes)
        before = role.permission_codes
        if codes - before and await _actor_holds_role(db, actor, role):
            # Same rule as set_roles: nobody widens their own effective permissions.
            raise PermissionDenied(
                "You cannot add permissions to a role you hold.", code="self_modification"
            )
        if codes != before:
            changes["permissions"] = {
                "added": sorted(codes - before),
                "removed": sorted(before - codes),
            }
            await _set_permissions(db, role, codes)
    if is_active is not None and is_active != role.is_active:
        if is_active and await _actor_holds_role(db, actor, role):
            raise PermissionDenied(
                "You cannot re-enable a role you hold.", code="self_modification"
            )
        changes["is_active"] = {"before": role.is_active, "after": is_active}
        role.is_active = is_active
    if changes:
        audit.record(
            db,
            category="role_management",
            action="role.update",
            actor=actor,
            resource_type="role",
            resource_id=role.id,
            details={"name": role.name, "changes": changes},
        )
        await db.commit()
        await db.refresh(role)
    return role


async def delete_role(db: AsyncSession, actor: Actor, role: Role) -> None:
    if role.is_system:
        raise PermissionDenied("System roles cannot be deleted.", code="system_role")
    ensure_can_grant(actor, role.permission_codes)
    users = await role_user_count(db, role.id)
    if users:
        raise Conflict(
            f"Role is assigned to {users} user(s). Reassign them or disable the role first.",
            code="role_in_use",
        )
    audit.record(
        db,
        category="role_management",
        action="role.delete",
        actor=actor,
        resource_type="role",
        resource_id=role.id,
        details={"name": role.name, "key": role.key, "permissions": sorted(role.permission_codes)},
    )
    await db.delete(role)
    await db.commit()
