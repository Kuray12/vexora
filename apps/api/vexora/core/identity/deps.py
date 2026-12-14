"""Authentication & authorization dependencies.

Usage::

    @router.get("/users", dependencies=[Depends(require_permission("users.read"))])
    async def list_users(auth: AuthContext = Depends(require_permission("users.read"))): ...
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor, RequestContext, request_context
from vexora.api.errors import PermissionDenied, Unauthorized
from vexora.config import get_settings
from vexora.core.audit import service as audit
from vexora.core.identity.models import Session, User
from vexora.core.rbac import service as rbac
from vexora.core.security.tokens import hash_token, tokens_match
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow
from vexora.db.session import get_db

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
LAST_SEEN_RESOLUTION = timedelta(seconds=60)


@dataclass
class AuthContext:
    session: Session
    user: User
    permissions: frozenset[str]
    ctx: RequestContext
    restrictions: list[str] = field(default_factory=list)

    @property
    def actor(self) -> Actor:
        return Actor(
            user_id=self.user.id, label=self.user.email, ctx=self.ctx, permissions=self.permissions
        )


async def _resolve(request: Request, db: AsyncSession, *, allow_pending_mfa: bool) -> AuthContext:
    cfg = get_settings()
    token = request.cookies.get(cfg.session_cookie_name)
    if not token:
        raise Unauthorized("Authentication required.")
    sess = await db.scalar(select(Session).where(Session.token_hash == hash_token(token)))
    now = utcnow()
    if sess is None or sess.revoked_at is not None or sess.expires_at <= now:
        raise Unauthorized("Session expired or invalid.", code="session_expired")

    sec = (await settings_service.load(db)).security
    if sess.mfa_verified and now - sess.last_seen_at > timedelta(minutes=sec.session_idle_minutes):
        sess.revoked_at, sess.revoked_reason = now, "idle_timeout"
        await db.commit()
        raise Unauthorized("Session expired due to inactivity.", code="session_expired")
    if not sess.mfa_verified and not allow_pending_mfa:
        raise Unauthorized("MFA verification required.", code="mfa_required")

    user = sess.user
    if not user.is_active:
        sess.revoked_at, sess.revoked_reason = now, "user_disabled"
        await db.commit()
        raise Unauthorized("Session expired or invalid.", code="session_expired")

    ctx = request_context(request)
    if request.method in UNSAFE_METHODS and not tokens_match(
        request.headers.get("x-csrf-token"), sess.csrf_token_hash
    ):
        await audit.record_now(
            category="authorization",
            action="access.denied",
            outcome="denied",
            ctx=ctx,
            actor_user_id=user.id,
            actor_label=user.email,
            details={"reason": "csrf", "method": request.method, "path": request.url.path},
        )
        raise PermissionDenied("Missing or invalid CSRF token.", code="csrf_failed")

    if sess.mfa_verified and now - sess.last_seen_at > LAST_SEEN_RESOLUTION:
        sess.last_seen_at = now
        await db.commit()

    restrictions: list[str] = []
    if user.must_change_password:
        restrictions.append("password_change_required")
    # a trusted identity provider that asserted MFA satisfies the MFA policy for SSO sessions
    if sec.mfa_required and not user.mfa_enabled and sess.auth_method != "sso_mfa":
        restrictions.append("mfa_enrollment_required")

    perms = await rbac.effective_permissions(db, user.id)
    from vexora.ai_intelligence.llm.attribution import acting_for

    acting_for(user.id)  # AI calls made while serving this request count for this user
    return AuthContext(
        session=sess, user=user, permissions=perms, ctx=ctx, restrictions=restrictions
    )


async def pending_or_full_session(
    request: Request, db: AsyncSession = Depends(get_db)
) -> AuthContext:
    """Valid session, including one still awaiting the MFA step."""
    return await _resolve(request, db, allow_pending_mfa=True)


async def restricted_session(request: Request, db: AsyncSession = Depends(get_db)) -> AuthContext:
    """Fully authenticated session; forced-flow restrictions are tolerated."""
    return await _resolve(request, db, allow_pending_mfa=False)


async def current_auth(auth: AuthContext = Depends(restricted_session)) -> AuthContext:
    """Fully authenticated, unrestricted session."""
    if auth.restrictions:
        raise PermissionDenied(
            "Complete the required account action first.",
            code=auth.restrictions[0],
            details={"restrictions": auth.restrictions},
        )
    return auth


def require_permission(*codes: str) -> Callable[..., Awaitable[AuthContext]]:
    """Require *all* listed permissions."""
    required = frozenset(codes)

    async def _dep(request: Request, auth: AuthContext = Depends(current_auth)) -> AuthContext:
        missing = required - auth.permissions
        if missing:
            await audit.record_now(
                category="authorization",
                action="access.denied",
                outcome="denied",
                ctx=auth.ctx,
                actor_user_id=auth.user.id,
                actor_label=auth.user.email,
                details={
                    "missing": sorted(missing),
                    "method": request.method,
                    "path": request.url.path,
                },
            )
            raise PermissionDenied(
                "You do not have permission to perform this action.",
                details={"missing": sorted(missing)},
            )
        return auth

    return _dep


def require_any_permission(*codes: str) -> Callable[..., Awaitable[AuthContext]]:
    """Require *at least one* of the listed permissions."""
    allowed = frozenset(codes)

    async def _dep(request: Request, auth: AuthContext = Depends(current_auth)) -> AuthContext:
        if not allowed & auth.permissions:
            await audit.record_now(
                category="authorization",
                action="access.denied",
                outcome="denied",
                ctx=auth.ctx,
                actor_user_id=auth.user.id,
                actor_label=auth.user.email,
                details={
                    "any_of": sorted(allowed),
                    "method": request.method,
                    "path": request.url.path,
                },
            )
            raise PermissionDenied(
                "You do not have permission to perform this action.",
                details={"any_of": sorted(allowed)},
            )
        return auth

    return _dep
