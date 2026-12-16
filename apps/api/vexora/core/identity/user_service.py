"""User administration. Every mutation enforces the RBAC escalation guards."""

from __future__ import annotations

import secrets
import string
import uuid

from sqlalchemy import Select, delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity import auth_service
from vexora.core.identity.models import MfaRecoveryCode, User
from vexora.core.rbac import service as rbac
from vexora.core.rbac.models import Role, UserRole
from vexora.core.rbac.registry import SUPER_ADMIN
from vexora.core.security import passwords
from vexora.core.settings import service as settings_service

_TEMP_ALPHABET = (
    "".join(c for c in string.ascii_letters + string.digits if c not in "Il1O0o") + "-_.!@#"
)


def generate_temporary_password(length: int = 20) -> str:
    while True:
        pw = "".join(secrets.choice(_TEMP_ALPHABET) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
        ):
            return pw


def users_query(
    *, search: str | None = None, status: str | None = None, role_id: uuid.UUID | None = None
) -> Select[tuple[User]]:
    stmt = select(User)
    if search:
        like = f"%{search.strip().lower().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                User.email.like(like),
                User.username.like(like),
                func.lower(User.full_name).like(like),
            )
        )
    if status == "active":
        stmt = stmt.where(User.is_active.is_(True))
    elif status == "disabled":
        stmt = stmt.where(User.is_active.is_(False))
    elif status == "locked":
        stmt = stmt.where(User.locked_until > func.now())
    if role_id:
        stmt = stmt.where(User.id.in_(select(UserRole.user_id).where(UserRole.role_id == role_id)))
    return stmt


async def get_user(db: AsyncSession, user_id: uuid.UUID) -> User:
    user = await db.get(User, user_id)
    if user is None:
        raise NotFound("User not found.")
    return user


async def _load_roles(db: AsyncSession, role_ids: list[uuid.UUID]) -> list[Role]:
    ids = set(role_ids)
    roles = list((await db.scalars(select(Role).where(Role.id.in_(ids)))).all()) if ids else []
    if len(roles) != len(ids):
        raise ValidationFailed("One or more roles do not exist.", code="unknown_role")
    inactive = [r.name for r in roles if not r.is_active]
    if inactive:
        raise ValidationFailed("Disabled roles cannot be assigned.", details={"roles": inactive})
    return roles


async def _guard_target(db: AsyncSession, actor: Actor, user: User) -> frozenset[str]:
    # Every assigned role counts, disabled ones too: re-enabling a role would otherwise hand the
    # privilege back to an account a lower administrator has just taken over.
    perms = await rbac.assigned_permissions(db, user.id)
    rbac.ensure_can_manage_target(actor, user.id, perms)
    return perms


async def _is_super_admin(db: AsyncSession, user_id: uuid.UUID) -> bool:
    return bool(
        await db.scalar(
            select(UserRole.user_id)
            .join(Role, Role.id == UserRole.role_id)
            .where(UserRole.user_id == user_id, Role.key == SUPER_ADMIN)
        )
    )


async def _ensure_not_last_super_admin(db: AsyncSession, user: User) -> None:
    if (
        user.is_active
        and await _is_super_admin(db, user.id)
        and await rbac.count_active_super_admins(db, excluding=user.id) == 0
    ):
        raise Conflict(
            "This is the last active Super Admin. Assign another Super Admin first.",
            code="last_super_admin",
        )


async def _ensure_unique(
    db: AsyncSession, *, email: str | None, username: str | None, exclude: uuid.UUID | None = None
) -> None:
    conds = []
    if email:
        conds.append(User.email == email)
    if username:
        conds.append(User.username == username)
    if not conds:
        return
    stmt = select(User).where(or_(*conds))
    if exclude:
        stmt = stmt.where(User.id != exclude)
    clash = await db.scalar(stmt)
    if clash:
        field = "email" if email and clash.email == email else "username"
        raise Conflict(f"A user with this {field} already exists.", code=f"{field}_taken")


async def create_user(
    db: AsyncSession,
    actor: Actor,
    *,
    email: str,
    username: str,
    full_name: str,
    role_ids: list[uuid.UUID],
    password: str | None = None,
    must_change_password: bool = True,
) -> tuple[User, str | None]:
    """Create a local user. Returns (user, temporary_password_or_None)."""
    email, username = email.strip().lower(), username.strip().lower()
    await _ensure_unique(db, email=email, username=username)
    roles = await _load_roles(db, role_ids)
    rbac.ensure_can_grant(
        actor, set().union(*(r.permission_codes for r in roles)) if roles else set()
    )

    temp: str | None = None
    if password is None:
        temp = password = generate_temporary_password()
    else:
        sec = (await settings_service.load(db)).security
        problems = passwords.validate_password(
            password,
            passwords.PasswordPolicy(sec.password_min_length),
            username=username,
            email=email,
        )
        if problems:
            raise ValidationFailed(
                "Password does not meet the policy.",
                code="password_policy",
                details={"problems": problems},
            )

    user = User(
        id=uuid.uuid4(),
        email=email,
        username=username,
        full_name=full_name.strip(),
        password_hash=passwords.hash_password(password),
        must_change_password=must_change_password,
        created_by_id=actor.user_id,
    )
    db.add(user)
    await db.flush()
    for r in roles:
        db.add(UserRole(user_id=user.id, role_id=r.id, assigned_by_id=actor.user_id))
    audit.record(
        db,
        category="user_management",
        action="user.create",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"email": email, "username": username, "roles": sorted(r.key for r in roles)},
    )
    await db.commit()
    await db.refresh(user)
    return user, temp


async def update_user(
    db: AsyncSession, actor: Actor, user: User, *, full_name: str | None, email: str | None
) -> User:
    if actor.user_id != user.id:
        await _guard_target(db, actor, user)
    changes: dict[str, object] = {}
    if full_name is not None and full_name.strip() != user.full_name:
        changes["full_name"] = {"before": user.full_name, "after": full_name.strip()}
        user.full_name = full_name.strip()
    if email is not None and email.strip().lower() != user.email:
        new_email = email.strip().lower()
        await _ensure_unique(db, email=new_email, username=None, exclude=user.id)
        changes["email"] = {"before": user.email, "after": new_email}
        user.email = new_email
    if changes:
        audit.record(
            db,
            category="user_management",
            action="user.update",
            actor=actor,
            resource_type="user",
            resource_id=user.id,
            details={"changes": changes},
        )
        await db.commit()
        await db.refresh(user)
    return user


async def set_roles(db: AsyncSession, actor: Actor, user: User, role_ids: list[uuid.UUID]) -> User:
    if actor.user_id == user.id:
        raise PermissionDenied("You cannot change your own roles.", code="self_modification")
    await _guard_target(db, actor, user)
    roles = await _load_roles(db, role_ids)
    current = {link.role_id: link for link in user.role_links}
    wanted = {r.id: r for r in roles}
    added = [wanted[i] for i in wanted.keys() - current.keys()]
    removed = [current[i].role for i in current.keys() - wanted.keys()]
    if not added and not removed:
        return user
    rbac.ensure_can_grant(
        actor, set().union(*(r.permission_codes for r in added)) if added else set()
    )
    if any(r.key == SUPER_ADMIN for r in removed):
        await _ensure_not_last_super_admin(db, user)
    for r in removed:
        user.role_links.remove(current[r.id])
    for r in added:
        user.role_links.append(
            UserRole(user_id=user.id, role_id=r.id, assigned_by_id=actor.user_id)
        )
    audit.record(
        db,
        category="user_management",
        action="user.roles_update",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"added": sorted(r.key for r in added), "removed": sorted(r.key for r in removed)},
    )
    await db.commit()
    await db.refresh(user)
    return user


async def set_active(db: AsyncSession, actor: Actor, user: User, active: bool) -> User:
    if actor.user_id == user.id:
        raise PermissionDenied(
            "You cannot disable or enable your own account.", code="self_modification"
        )
    await _guard_target(db, actor, user)
    if user.is_active == active:
        return user
    if not active:
        await _ensure_not_last_super_admin(db, user)
        await auth_service.revoke_user_sessions(db, user.id, "user_disabled")
    user.is_active = active
    audit.record(
        db,
        category="user_management",
        action="user.enable" if active else "user.disable",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email},
    )
    await db.commit()
    await db.refresh(user)
    return user


async def reset_password(db: AsyncSession, actor: Actor, user: User) -> str:
    if actor.user_id == user.id:
        raise PermissionDenied(
            "Use Account → Change password for your own account.", code="self_modification"
        )
    await _guard_target(db, actor, user)
    temp = generate_temporary_password()
    user.password_hash = passwords.hash_password(temp)
    user.must_change_password = True
    user.failed_login_count = 0
    user.locked_until = None
    revoked = await auth_service.revoke_user_sessions(db, user.id, "password_reset")
    audit.record(
        db,
        category="user_management",
        action="user.password_reset",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    return temp


async def reset_mfa(db: AsyncSession, actor: Actor, user: User) -> User:
    if actor.user_id == user.id:
        raise PermissionDenied("Use Account → MFA for your own account.", code="self_modification")
    await _guard_target(db, actor, user)
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_last_used_step = None
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    revoked = await auth_service.revoke_user_sessions(db, user.id, "mfa_reset")
    audit.record(
        db,
        category="user_management",
        action="user.mfa_reset",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    await db.refresh(user)
    return user


async def unlock(db: AsyncSession, actor: Actor, user: User) -> User:
    await _guard_target(db, actor, user)
    user.locked_until = None
    user.failed_login_count = 0
    audit.record(
        db,
        category="user_management",
        action="user.unlock",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    await db.refresh(user)
    return user


async def revoke_sessions(db: AsyncSession, actor: Actor, user: User) -> int:
    if actor.user_id != user.id:
        await _guard_target(db, actor, user)
    revoked = await auth_service.revoke_user_sessions(db, user.id, "admin_revoked")
    audit.record(
        db,
        category="user_management",
        action="user.sessions_revoke",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    return revoked
