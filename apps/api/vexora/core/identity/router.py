from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import RequestContext, request_context
from vexora.api.errors import NotFound
from vexora.api.pagination import Page, PageParams, page_params
from vexora.config import get_settings
from vexora.core.audit import service as audit
from vexora.core.identity import auth_service, password_reset, sso, user_service
from vexora.core.identity import schemas as s
from vexora.core.identity.deps import (
    AuthContext,
    current_auth,
    pending_or_full_session,
    require_permission,
    restricted_session,
)
from vexora.core.identity.models import Session, User
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow
from vexora.db.session import get_db, get_sessionmaker

auth_router = APIRouter(prefix="/auth", tags=["auth"])
users_router = APIRouter(prefix="/users", tags=["users"])

DB = Annotated[AsyncSession, Depends(get_db)]


def user_out(user: User) -> s.UserOut:
    now = utcnow()
    return s.UserOut(
        id=user.id,
        email=user.email,
        username=user.username,
        full_name=user.full_name,
        auth_source=user.auth_source,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        mfa_enabled=user.mfa_enabled,
        locked_until=user.locked_until if user.is_locked(now) else None,
        is_locked=user.is_locked(now),
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        roles=sorted(
            (s.RoleSummary.model_validate(link.role) for link in user.role_links),
            key=lambda r: r.name,
        ),
    )


def _set_session_cookies(response: Response, issued: auth_service.IssuedSession) -> None:
    cfg = get_settings()
    max_age = None
    if issued.session.remember_me and issued.session.mfa_verified:
        max_age = int((issued.session.expires_at - utcnow()).total_seconds())
    common = {"secure": cfg.cookie_secure, "samesite": "lax", "path": "/", "max_age": max_age}
    response.set_cookie(cfg.session_cookie_name, issued.token, httponly=True, **common)
    response.set_cookie(cfg.csrf_cookie_name, issued.csrf_token, httponly=False, **common)


def _clear_session_cookies(response: Response) -> None:
    cfg = get_settings()
    for name in (cfg.session_cookie_name, cfg.csrf_cookie_name):
        response.delete_cookie(name, path="/", secure=cfg.cookie_secure, samesite="lax")


# --------------------------------------------------------------------------- #
# /auth
# --------------------------------------------------------------------------- #


@auth_router.get("/providers", response_model=s.ProvidersOut)
async def providers(db: DB) -> s.ProvidersOut:
    return s.ProvidersOut(
        local=True,
        sso=[
            s.ProviderOut(key=p.key, kind=p.kind, display_name=p.display_name)
            for p in await sso.enabled_providers(db)
        ],
        self_service_password_reset=await password_reset.available(db),
    )


async def _send_reset(ctx: RequestContext, identifier: str) -> None:
    async with get_sessionmaker()() as db:
        try:
            await password_reset.request_reset(db, ctx, identifier)
        except Exception:  # never surfaces to the requester
            import logging

            logging.getLogger("vexora.identity").exception("password reset request failed")


@auth_router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(
    body: s.PasswordForgot, request: Request, background: BackgroundTasks
) -> dict[str, str]:
    """Always the same answer; the e-mail (if any) is sent after the response."""
    from vexora.api.errors import RateLimited

    limiter = request.app.state.rate_limiter
    cfg = get_settings()
    ctx = request_context(request)
    ident = body.identifier.strip().lower()[:320]
    window = cfg.login_rate_limit_window_seconds
    if not (
        await limiter.hit(f"pwreset:ip:{ctx.ip}", cfg.login_rate_limit_per_ip, window)
        and await limiter.hit(f"pwreset:acct:{ident}", 3, window)
    ):
        raise RateLimited("Too many reset requests. Try again later.")
    background.add_task(_send_reset, ctx, ident)
    return {"status": "If the account exists and can reset its password, an e-mail is on its way."}


@auth_router.post("/password/reset", status_code=status.HTTP_204_NO_CONTENT)
async def reset_password_with_token(body: s.PasswordReset, request: Request, db: DB) -> None:
    from vexora.api.errors import RateLimited

    limiter = request.app.state.rate_limiter
    cfg = get_settings()
    ctx = request_context(request)
    if not await limiter.hit(
        f"pwreset:use:{ctx.ip}", cfg.login_rate_limit_per_ip, cfg.login_rate_limit_window_seconds
    ):
        raise RateLimited("Too many attempts. Try again later.")
    await password_reset.complete_reset(db, ctx, body.token, body.new_password)


@auth_router.post("/login", response_model=s.LoginResponse)
async def login(
    body: s.LoginRequest, request: Request, response: Response, db: DB
) -> s.LoginResponse:
    limiter = request.app.state.rate_limiter
    status_, issued = await auth_service.login(
        db,
        limiter,
        request_context(request),
        identifier=body.identifier,
        password=body.password,
        remember_me=body.remember_me,
    )
    _set_session_cookies(response, issued)
    return s.LoginResponse(status=status_)  # type: ignore[arg-type]


@auth_router.post("/mfa/verify", response_model=s.LoginResponse)
async def mfa_verify(
    body: s.MfaCode,
    request: Request,
    response: Response,
    db: DB,
    auth: AuthContext = Depends(pending_or_full_session),
) -> s.LoginResponse:
    limiter = request.app.state.rate_limiter
    cfg = get_settings()
    if not await limiter.hit(
        f"mfa:{auth.user.id}", cfg.login_rate_limit_per_account, cfg.login_rate_limit_window_seconds
    ):
        from vexora.api.errors import RateLimited

        raise RateLimited("Too many verification attempts. Try again later.")
    issued = await auth_service.verify_mfa(db, auth.session, auth.ctx, body.code)
    _set_session_cookies(response, issued)
    return s.LoginResponse(status="authenticated")


@auth_router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response, db: DB, auth: AuthContext = Depends(pending_or_full_session)
) -> Response:
    await auth_service.revoke_session(db, auth.session, "logout")
    audit.record(
        db,
        category="authentication",
        action="auth.logout",
        actor=auth.actor,
        resource_type="session",
        resource_id=auth.session.id,
    )
    await db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_session_cookies(response)
    return response


@auth_router.get("/me", response_model=s.MeOut)
async def me(db: DB, auth: AuthContext = Depends(restricted_session)) -> s.MeOut:
    org = (await settings_service.load(db)).organization
    return s.MeOut(
        user=user_out(auth.user),
        permissions=sorted(auth.permissions),
        restrictions=auth.restrictions,
        session=s.SessionInfo(
            id=auth.session.id,
            expires_at=auth.session.expires_at,
            remember_me=auth.session.remember_me,
        ),
        organization_name=org.name,
    )


@auth_router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    body: s.PasswordChange,
    response: Response,
    db: DB,
    auth: AuthContext = Depends(restricted_session),
) -> Response:
    """Change the own password. Other sessions are revoked; this one gets a new token."""
    issued = await auth_service.change_password(
        db, auth.actor, auth.user, auth.session, body.current_password, body.new_password, auth.ctx
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    _set_session_cookies(response, issued)
    return response


async def _mfa_rate_limit(request: Request, user_id: uuid.UUID, scope: str = "mfa") -> None:
    from vexora.api.errors import RateLimited

    cfg = get_settings()
    if not await request.app.state.rate_limiter.hit(
        f"{scope}:{user_id}", cfg.login_rate_limit_per_account, cfg.login_rate_limit_window_seconds
    ):
        raise RateLimited("Too many attempts. Try again later.")


@auth_router.post("/mfa/setup", response_model=s.MfaSetupOut)
async def mfa_setup(
    request: Request,
    db: DB,
    body: s.MfaSetup | None = None,
    auth: AuthContext = Depends(restricted_session),
) -> s.MfaSetupOut:
    """Start TOTP enrolment. Local accounts confirm with their current password; SSO accounts
    need a recent sign-in."""
    await _mfa_rate_limit(request, auth.user.id, "mfa-enrol")
    secret, uri = await auth_service.mfa_setup(
        db, auth.actor, auth.user, auth.session, body.password if body else None
    )
    return s.MfaSetupOut(secret=secret, otpauth_uri=uri)


@auth_router.post("/mfa/enable", response_model=s.RecoveryCodesOut)
async def mfa_enable(
    body: s.MfaEnable, request: Request, db: DB, auth: AuthContext = Depends(restricted_session)
) -> s.RecoveryCodesOut:
    """Enable MFA. The response holds the recovery codes: they are shown only this once."""
    await _mfa_rate_limit(request, auth.user.id, "mfa-enrol")
    return s.RecoveryCodesOut(
        codes=await auth_service.mfa_enable(
            db, auth.actor, auth.user, auth.session, body.code, body.password
        )
    )


@auth_router.get("/mfa/recovery-codes", response_model=s.RecoveryStatusOut)
async def recovery_status(db: DB, auth: AuthContext = Depends(current_auth)) -> s.RecoveryStatusOut:
    return s.RecoveryStatusOut(
        remaining=await auth_service.recovery_codes_remaining(db, auth.user.id)
    )


@auth_router.post("/mfa/recovery-codes", response_model=s.RecoveryCodesOut)
async def regenerate_recovery_codes(
    body: s.RecoveryRegenerate,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(current_auth),
) -> s.RecoveryCodesOut:
    await _mfa_rate_limit(request, auth.user.id)
    return s.RecoveryCodesOut(
        codes=await auth_service.regenerate_recovery_codes(
            db, auth.actor, auth.user, body.password, body.code
        )
    )


@auth_router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
async def mfa_disable(
    body: s.MfaDisable, db: DB, auth: AuthContext = Depends(current_auth)
) -> None:
    await auth_service.mfa_disable(db, auth.actor, auth.user, body.password, body.code)


@auth_router.get("/sessions", response_model=list[s.SessionOut])
async def my_sessions(db: DB, auth: AuthContext = Depends(current_auth)) -> list[s.SessionOut]:
    return [
        s.SessionOut(
            id=x.id,
            created_at=x.created_at,
            last_seen_at=x.last_seen_at,
            expires_at=x.expires_at,
            ip_address=str(x.ip_address) if x.ip_address else None,
            user_agent=x.user_agent,
            current=x.id == auth.session.id,
        )
        for x in await auth_service.active_sessions(db, auth.user.id)
    ]


@auth_router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_my_session(
    session_id: uuid.UUID, db: DB, auth: AuthContext = Depends(current_auth)
) -> None:
    target = await db.scalar(
        select(Session).where(Session.id == session_id, Session.user_id == auth.user.id)
    )
    if target is None:  # also covers other users' sessions (no IDOR oracle)
        raise NotFound("Session not found.")
    await auth_service.revoke_session(db, target, "user_revoked")
    audit.record(
        db,
        category="authentication",
        action="session.revoke",
        actor=auth.actor,
        resource_type="session",
        resource_id=target.id,
    )
    await db.commit()


# --------------------------------------------------------------------------- #
# /users
# --------------------------------------------------------------------------- #


@users_router.get("", response_model=Page[s.UserOut])
async def list_users(
    db: DB,
    _: AuthContext = Depends(require_permission("users.read")),
    pg: PageParams = Depends(page_params),
    q: Annotated[str | None, Query(max_length=100)] = None,
    status_: Annotated[
        Literal["active", "disabled", "locked"] | None, Query(alias="status")
    ] = None,
    role_id: uuid.UUID | None = None,
    sort: Literal["name", "email", "created_at", "last_login_at"] = "name",
    order: Literal["asc", "desc"] = "asc",
) -> Page[s.UserOut]:
    stmt = user_service.users_query(search=q, status=status_, role_id=role_id)
    total = await audit.count(db, stmt)
    col = {
        "name": User.full_name,
        "email": User.email,
        "created_at": User.created_at,
        "last_login_at": User.last_login_at,
    }[sort]
    stmt = stmt.order_by(
        col.desc().nulls_last() if order == "desc" else col.asc().nulls_last(), User.id
    )
    users = (await db.scalars(stmt.offset(pg.offset).limit(pg.page_size))).all()
    return Page(
        items=[user_out(u) for u in users], total=total, page=pg.page, page_size=pg.page_size
    )


@users_router.post("", response_model=s.UserCreated, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: s.UserCreate, db: DB, auth: AuthContext = Depends(require_permission("users.manage"))
) -> s.UserCreated:
    user, temp = await user_service.create_user(
        db,
        auth.actor,
        email=body.email,
        username=body.username,
        full_name=body.full_name,
        role_ids=body.role_ids,
    )
    assert temp is not None
    return s.UserCreated(user=user_out(user), temporary_password=temp)


@users_router.get("/{user_id}", response_model=s.UserOut)
async def get_user(
    user_id: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("users.read"))
) -> s.UserOut:
    return user_out(await user_service.get_user(db, user_id))


@users_router.patch("/{user_id}", response_model=s.UserOut)
async def update_user(
    user_id: uuid.UUID,
    body: s.UserUpdate,
    db: DB,
    auth: AuthContext = Depends(require_permission("users.manage")),
) -> s.UserOut:
    user = await user_service.get_user(db, user_id)
    return user_out(
        await user_service.update_user(
            db, auth.actor, user, full_name=body.full_name, email=body.email
        )
    )


@users_router.put("/{user_id}/roles", response_model=s.UserOut)
async def set_user_roles(
    user_id: uuid.UUID,
    body: s.RolesAssign,
    db: DB,
    auth: AuthContext = Depends(require_permission("users.manage")),
) -> s.UserOut:
    user = await user_service.get_user(db, user_id)
    return user_out(await user_service.set_roles(db, auth.actor, user, body.role_ids))


@users_router.put("/{user_id}/active", response_model=s.UserOut)
async def set_user_active(
    user_id: uuid.UUID,
    body: s.ActiveUpdate,
    db: DB,
    auth: AuthContext = Depends(require_permission("users.manage")),
) -> s.UserOut:
    user = await user_service.get_user(db, user_id)
    return user_out(await user_service.set_active(db, auth.actor, user, body.is_active))


@users_router.post("/{user_id}/reset-password", response_model=s.TemporaryPasswordOut)
async def reset_user_password(
    user_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("users.manage"))
) -> s.TemporaryPasswordOut:
    user = await user_service.get_user(db, user_id)
    return s.TemporaryPasswordOut(
        temporary_password=await user_service.reset_password(db, auth.actor, user)
    )


@users_router.post("/{user_id}/reset-mfa", response_model=s.UserOut)
async def reset_user_mfa(
    user_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("users.manage"))
) -> s.UserOut:
    user = await user_service.get_user(db, user_id)
    return user_out(await user_service.reset_mfa(db, auth.actor, user))


@users_router.post("/{user_id}/unlock", response_model=s.UserOut)
async def unlock_user(
    user_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("users.manage"))
) -> s.UserOut:
    user = await user_service.get_user(db, user_id)
    return user_out(await user_service.unlock(db, auth.actor, user))


@users_router.post("/{user_id}/revoke-sessions", response_model=s.CountOut)
async def revoke_user_sessions(
    user_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("users.manage"))
) -> s.CountOut:
    user = await user_service.get_user(db, user_id)
    return s.CountOut(count=await user_service.revoke_sessions(db, auth.actor, user))
