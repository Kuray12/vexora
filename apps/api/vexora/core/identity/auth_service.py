"""Authentication flows: login, MFA, sessions, password change."""

from __future__ import annotations

import hmac
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import pyotp
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor, RequestContext
from vexora.api.errors import AppError, Conflict, PermissionDenied, RateLimited, ValidationFailed
from vexora.config import get_settings
from vexora.core.audit import service as audit
from vexora.core.identity.models import MfaRecoveryCode, Session, User
from vexora.core.security import crypto, passwords
from vexora.core.security.ratelimit import RateLimiter
from vexora.core.security.tokens import hash_token, new_token
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow

MFA_PENDING_TTL = timedelta(minutes=5)
MFA_MAX_ATTEMPTS = 5
MFA_PURPOSE = "mfa-totp"
# SSO accounts have no password to re-enter: credential changes need a sign-in this recent.
REAUTH_WINDOW = timedelta(minutes=15)
TOTP_ISSUER = "VEXORA"
RECOVERY_CODE_COUNT = 10
# Upper-case letters and digits without 0/O/1/I/L: 31 symbols, 10 of them ~ 49 bits per code.
RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"


class InvalidCredentials(AppError):
    status_code = 401
    code = "invalid_credentials"

    def __init__(self) -> None:
        super().__init__("Invalid credentials, or the account is unavailable.")


@dataclass
class IssuedSession:
    session: Session
    token: str
    csrf_token: str


def _session_lifetime(remember_me: bool, sec: settings_service.SecuritySettings) -> timedelta:
    return (
        timedelta(days=sec.remember_me_days)
        if remember_me
        else timedelta(hours=sec.session_absolute_hours)
    )


async def find_user_by_identifier(db: AsyncSession, identifier: str) -> User | None:
    ident = identifier.strip().lower()
    return await db.scalar(select(User).where(or_(User.email == ident, User.username == ident)))


def _new_session(
    user: User,
    ctx: RequestContext,
    *,
    remember_me: bool,
    mfa_verified: bool,
    expires_at: datetime,
    auth_method: str = "password",
) -> IssuedSession:
    token, csrf = new_token(), new_token()
    sess = Session(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash=hash_token(token),
        csrf_token_hash=hash_token(csrf),
        mfa_verified=mfa_verified,
        remember_me=remember_me,
        ip_address=ctx.ip,
        user_agent=ctx.user_agent,
        expires_at=expires_at,
        auth_method=auth_method,
    )
    return IssuedSession(sess, token, csrf)


async def login(
    db: AsyncSession,
    limiter: RateLimiter,
    ctx: RequestContext,
    *,
    identifier: str,
    password: str,
    remember_me: bool,
) -> tuple[str, IssuedSession]:
    cfg = get_settings()
    ident = identifier.strip().lower()[:320]
    window = cfg.login_rate_limit_window_seconds
    ip_ok = await limiter.hit(f"login:ip:{ctx.ip}", cfg.login_rate_limit_per_ip, window)
    acct_ok = await limiter.hit(f"login:acct:{ident}", cfg.login_rate_limit_per_account, window)
    if not (ip_ok and acct_ok):
        await audit.record_now(
            category="authentication",
            action="auth.login",
            outcome="failure",
            ctx=ctx,
            actor_label=ident,
            details={"reason": "rate_limited"},
        )
        raise RateLimited("Too many sign-in attempts. Try again later.")

    sec = (await settings_service.load(db)).security
    now = utcnow()
    user = await find_user_by_identifier(db, ident)

    def fail(reason: str, u: User | None = None) -> None:
        audit.record(
            db,
            category="authentication",
            action="auth.login",
            outcome="failure",
            ctx=ctx,
            actor_user_id=u.id if u else None,
            actor_label=u.email if u else ident,
            resource_type="user",
            resource_id=u.id if u else None,
            details={"reason": reason},
        )

    if user is None or user.password_hash is None:
        passwords.burn_dummy_verify(password)
        fail("unknown_user" if user is None else "no_local_password", user)
        await db.commit()
        raise InvalidCredentials()

    password_ok = passwords.verify_password(user.password_hash, password)

    if not user.is_active:
        fail("disabled", user)
        await db.commit()
        raise InvalidCredentials()
    if user.is_locked(now):
        fail("locked", user)
        await db.commit()
        raise InvalidCredentials()
    if not password_ok:
        user.failed_login_count += 1
        fail("bad_password", user)
        if user.failed_login_count >= sec.lockout_threshold:
            user.locked_until = now + timedelta(minutes=sec.lockout_minutes)
            user.failed_login_count = 0
            audit.record(
                db,
                category="authentication",
                action="auth.lockout",
                outcome="success",
                ctx=ctx,
                actor_user_id=user.id,
                actor_label=user.email,
                resource_type="user",
                resource_id=user.id,
                details={"locked_until": user.locked_until, "threshold": sec.lockout_threshold},
            )
        await db.commit()
        raise InvalidCredentials()

    # Password verified.
    user.failed_login_count = 0
    user.locked_until = None
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)

    if user.mfa_enabled:
        issued = _new_session(
            user, ctx, remember_me=remember_me, mfa_verified=False, expires_at=now + MFA_PENDING_TTL
        )
        status = "mfa_required"
    else:
        issued = _new_session(
            user,
            ctx,
            remember_me=remember_me,
            mfa_verified=True,
            expires_at=now + _session_lifetime(remember_me, sec),
        )
        user.last_login_at = now
        status = "authenticated"
    db.add(issued.session)
    audit.record(
        db,
        category="authentication",
        action="auth.login",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_label=user.email,
        resource_type="session",
        resource_id=issued.session.id,
        details={
            "stage": "password" if status == "mfa_required" else "complete",
            "remember_me": remember_me,
        },
    )
    await db.commit()
    await limiter.reset(f"login:acct:{ident}")
    return status, issued


# --------------------------------------------------------------------------- #
# MFA
# --------------------------------------------------------------------------- #


def _match_totp_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Return the matched TOTP time-step (±1 step tolerance) or None."""
    code = code.strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    step_now = int(now // totp.interval)
    for step in (step_now, step_now - 1, step_now + 1):
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def new_recovery_code() -> str:
    raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
    return f"{raw[:5]}-{raw[5:]}"


def normalize_recovery_code(code: str) -> str | None:
    """Upper-case, drop separators; None when it cannot be a recovery code."""
    c = code.strip().upper().replace("-", "").replace(" ", "")
    if len(c) != 10 or any(ch not in RECOVERY_ALPHABET for ch in c):
        return None
    return c


async def generate_recovery_codes(db: AsyncSession, user: User) -> list[str]:
    """Replace the user's recovery codes; the plain codes are returned once and never stored."""
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    codes = [new_recovery_code() for _ in range(RECOVERY_CODE_COUNT)]
    for c in codes:
        db.add(
            MfaRecoveryCode(
                id=uuid.uuid4(),
                user_id=user.id,
                code_hash=hash_token(normalize_recovery_code(c) or ""),
            )
        )
    return codes


async def recovery_codes_remaining(db: AsyncSession, user_id: uuid.UUID) -> int:
    return int(
        await db.scalar(
            select(func.count())
            .select_from(MfaRecoveryCode)
            .where(MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None))
        )
        or 0
    )


async def _use_recovery_code(db: AsyncSession, user: User, code: str) -> bool:
    norm = normalize_recovery_code(code)
    if norm is None or not user.mfa_enabled:
        return False
    row = await db.scalar(
        select(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user.id,
            MfaRecoveryCode.code_hash == hash_token(norm),
            MfaRecoveryCode.used_at.is_(None),
        )
        .with_for_update()
    )
    if row is None:
        return False
    row.used_at = utcnow()
    return True


async def check_second_factor(db: AsyncSession, user: User, code: str) -> str | None:
    """Accept a TOTP code or an unused recovery code. Returns the method used, or None."""
    if await _check_user_totp(db, user, code):
        return "totp"
    if await _use_recovery_code(db, user, code):
        return "recovery_code"
    return None


async def _check_user_totp(db: AsyncSession, user: User, code: str) -> bool:
    if not user.mfa_secret_encrypted:
        return False
    secret = crypto.decrypt(user.mfa_secret_encrypted, purpose=MFA_PURPOSE)
    step = _match_totp_step(secret, code)
    if step is None:
        return False
    # Replay guard: lock the user row and compare with the committed last step, so two
    # concurrent requests with the same code cannot both pass (the second waits for the lock
    # and then sees the step the first one stored).
    last = await db.scalar(
        select(User.mfa_last_used_step).where(User.id == user.id).with_for_update()
    )
    if last is not None and step <= last:
        return False  # replay of an already-used code
    user.mfa_last_used_step = step
    return True


async def verify_mfa(
    db: AsyncSession, session: Session, ctx: RequestContext, code: str
) -> IssuedSession:
    user = session.user
    sec = (await settings_service.load(db)).security
    if session.mfa_verified:
        raise Conflict("This session has already completed MFA.", code="mfa_already_verified")
    method = await check_second_factor(db, user, code)
    if method is None:
        session.mfa_failed_attempts += 1
        exhausted = session.mfa_failed_attempts >= MFA_MAX_ATTEMPTS
        if exhausted:
            session.revoked_at = utcnow()
            session.revoked_reason = "mfa_attempts_exceeded"
        audit.record(
            db,
            category="authentication",
            action="auth.mfa_verify",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_label=user.email,
            resource_type="session",
            resource_id=session.id,
            details={"attempts": session.mfa_failed_attempts, "session_revoked": exhausted},
        )
        await db.commit()
        raise AppError(
            "Invalid verification code." + (" Sign in again." if exhausted else ""),
            code="invalid_mfa_code",
            status_code=401,
        )
    # Rotate the session token on privilege change (session fixation defence).
    now = utcnow()
    session.revoked_at = now
    session.revoked_reason = "mfa_upgraded"
    issued = _new_session(
        user,
        ctx,
        remember_me=session.remember_me,
        mfa_verified=True,
        expires_at=now + _session_lifetime(session.remember_me, sec),
        auth_method=session.auth_method or "password",
    )
    db.add(issued.session)
    user.last_login_at = now
    audit.record(
        db,
        category="authentication",
        action="auth.mfa_verify",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_label=user.email,
        resource_type="session",
        resource_id=issued.session.id,
        details={"method": method},
    )
    if method == "recovery_code":
        audit.record(
            db,
            category="authentication",
            action="auth.mfa_recovery_code_used",
            ctx=ctx,
            actor_user_id=user.id,
            actor_label=user.email,
            resource_type="user",
            resource_id=user.id,
            details={"remaining": await recovery_codes_remaining(db, user.id)},
        )
    await db.commit()
    return issued


async def reauthenticate(
    db: AsyncSession,
    actor: Actor,
    user: User,
    session: Session,
    password: str | None,
    *,
    action: str,
) -> None:
    """Step-up check before a credential change made with only a session.

    Local accounts re-enter their current password. SSO accounts have no VEXORA password, so
    their session must come from a recent sign-in (``REAUTH_WINDOW``): an old, possibly stolen
    session cannot be used, and the user signs in at the provider again to continue.
    """
    if user.password_hash is not None:
        if password and passwords.verify_password(user.password_hash, password):
            return
        reason = "bad_current_password"
    elif session.created_at is not None and utcnow() - session.created_at <= REAUTH_WINDOW:
        return
    else:
        reason = "sign_in_too_old"
    audit.record(
        db,
        category="authentication",
        action=action,
        outcome="failure",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"reason": reason},
    )
    await db.commit()
    if reason == "bad_current_password":
        raise ValidationFailed("Current password is incorrect.", code="invalid_current_password")
    raise PermissionDenied(
        "Sign in again with single sign-on, then repeat this step.",
        code="reauthentication_required",
    )


async def mfa_setup(
    db: AsyncSession, actor: Actor, user: User, session: Session, password: str | None
) -> tuple[str, str]:
    if user.mfa_enabled:
        raise Conflict("MFA is already enabled.", code="mfa_already_enabled")
    await reauthenticate(db, actor, user, session, password, action="auth.mfa_setup")
    secret = pyotp.random_base32()
    user.mfa_pending_secret_encrypted = crypto.encrypt(secret, purpose=MFA_PURPOSE)
    await db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=TOTP_ISSUER)
    return secret, uri


async def mfa_enable(
    db: AsyncSession,
    actor: Actor,
    user: User,
    session: Session,
    code: str,
    password: str | None,
) -> list[str]:
    if user.mfa_enabled:
        raise Conflict("MFA is already enabled.", code="mfa_already_enabled")
    if not user.mfa_pending_secret_encrypted:
        raise Conflict("Start MFA setup first.", code="mfa_setup_required")
    await reauthenticate(db, actor, user, session, password, action="auth.mfa_enable")
    secret = crypto.decrypt(user.mfa_pending_secret_encrypted, purpose=MFA_PURPOSE)
    step = _match_totp_step(secret, code)
    if step is None:
        audit.record(
            db,
            category="authentication",
            action="auth.mfa_enable",
            outcome="failure",
            actor=actor,
            resource_type="user",
            resource_id=user.id,
        )
        await db.commit()
        raise ValidationFailed("Invalid verification code.", code="invalid_mfa_code")
    user.mfa_secret_encrypted = user.mfa_pending_secret_encrypted
    user.mfa_pending_secret_encrypted = None
    user.mfa_enabled = True
    user.mfa_last_used_step = step
    codes = await generate_recovery_codes(db, user)
    audit.record(
        db,
        category="authentication",
        action="auth.mfa_enable",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"recovery_codes": len(codes)},
    )
    await db.commit()
    return codes


async def regenerate_recovery_codes(
    db: AsyncSession, actor: Actor, user: User, password: str | None, code: str
) -> list[str]:
    """New recovery codes (old ones stop working).

    Local accounts: the password and a current TOTP code. SSO accounts have no VEXORA password,
    so a current TOTP code or an unused recovery code stands in for it.
    """
    if not user.mfa_enabled:
        raise Conflict("MFA is not enabled.", code="mfa_not_enabled")
    if user.password_hash is not None:
        ok = bool(password) and passwords.verify_password(user.password_hash, password or "")
        ok = ok and await _check_user_totp(db, user, code)
    else:
        ok = await check_second_factor(db, user, code) is not None
    if not ok:
        audit.record(
            db,
            category="authentication",
            action="auth.mfa_recovery_regenerate",
            outcome="failure",
            actor=actor,
            resource_type="user",
            resource_id=user.id,
        )
        await db.commit()
        raise ValidationFailed(
            "Password or verification code is incorrect.", code="invalid_credentials"
        )
    codes = await generate_recovery_codes(db, user)
    audit.record(
        db,
        category="authentication",
        action="auth.mfa_recovery_regenerate",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"recovery_codes": len(codes)},
    )
    await db.commit()
    return codes


async def mfa_disable(db: AsyncSession, actor: Actor, user: User, password: str, code: str) -> None:
    sec = (await settings_service.load(db)).security
    if sec.mfa_required:
        raise PermissionDenied(
            "MFA is mandatory for this organisation.", code="mfa_required_by_policy"
        )
    if not user.mfa_enabled:
        raise Conflict("MFA is not enabled.", code="mfa_not_enabled")
    if (
        not passwords.verify_password(user.password_hash, password)
        or await check_second_factor(db, user, code) is None
    ):
        audit.record(
            db,
            category="authentication",
            action="auth.mfa_disable",
            outcome="failure",
            actor=actor,
            resource_type="user",
            resource_id=user.id,
        )
        await db.commit()
        raise ValidationFailed(
            "Password or verification code is incorrect.", code="invalid_credentials"
        )
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_last_used_step = None
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    audit.record(
        db,
        category="authentication",
        action="auth.mfa_disable",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()


# --------------------------------------------------------------------------- #
# Sessions & password
# --------------------------------------------------------------------------- #


async def revoke_session(db: AsyncSession, session: Session, reason: str) -> None:
    if session.revoked_at is None:
        session.revoked_at = utcnow()
        session.revoked_reason = reason


async def revoke_user_sessions(
    db: AsyncSession, user_id: uuid.UUID, reason: str, *, except_session: uuid.UUID | None = None
) -> int:
    stmt = (
        update(Session)
        .where(Session.user_id == user_id, Session.revoked_at.is_(None))
        .values(revoked_at=func.now(), revoked_reason=reason)
    )
    if except_session:
        stmt = stmt.where(Session.id != except_session)
    result = await db.execute(stmt)
    # A linked Telegram chat is a long-lived credential: drop it with the sessions
    # (password change/reset, MFA reset, disable, admin revoke).
    from vexora.ai_intelligence.telegram import service as telegram

    await telegram.unlink_user(db, user_id)
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


async def active_sessions(db: AsyncSession, user_id: uuid.UUID) -> list[Session]:
    now = utcnow()
    rows = await db.scalars(
        select(Session)
        .where(
            Session.user_id == user_id,
            Session.revoked_at.is_(None),
            Session.expires_at > now,
            Session.mfa_verified.is_(True),
        )
        .order_by(Session.last_seen_at.desc())
    )
    return list(rows.all())


async def change_password(
    db: AsyncSession,
    actor: Actor,
    user: User,
    session: Session,
    current: str,
    new: str,
    ctx: RequestContext | None = None,
) -> IssuedSession:
    """Change the password. Every other session is revoked and the current one is replaced by
    a new token (returned), so a copy of the old cookie stops working too."""
    sec = (await settings_service.load(db)).security
    if not passwords.verify_password(user.password_hash, current):
        audit.record(
            db,
            category="authentication",
            action="auth.password_change",
            outcome="failure",
            actor=actor,
            resource_type="user",
            resource_id=user.id,
            details={"reason": "bad_current_password"},
        )
        await db.commit()
        raise ValidationFailed("Current password is incorrect.", code="invalid_current_password")
    problems = passwords.validate_password(
        new,
        passwords.PasswordPolicy(sec.password_min_length),
        username=user.username,
        email=user.email,
    )
    if passwords.verify_password(user.password_hash, new):
        problems.append("New password must differ from the current password.")
    if problems:
        raise ValidationFailed(
            "Password does not meet the policy.",
            code="password_policy",
            details={"problems": problems},
        )
    user.password_hash = passwords.hash_password(new)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    revoked = await revoke_user_sessions(db, user.id, "password_changed", except_session=session.id)
    # Rotate the current session token as well (same expiry, same MFA state).
    session.revoked_at = utcnow()
    session.revoked_reason = "password_changed_rotated"
    issued = _new_session(
        user,
        ctx or actor.ctx,
        remember_me=session.remember_me,
        mfa_verified=session.mfa_verified,
        expires_at=session.expires_at,
        auth_method=session.auth_method or "password",
    )
    db.add(issued.session)
    audit.record(
        db,
        category="authentication",
        action="auth.password_change",
        actor=actor,
        resource_type="user",
        resource_id=user.id,
        details={"other_sessions_revoked": revoked, "session_rotated": True},
    )
    await db.commit()
    return issued
