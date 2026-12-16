"""Self-service password reset by e-mail.

Off by default. It is offered only when an administrator enables it (Settings → Security), an
e-mail notification channel is pinned as the account e-mail channel in Settings → Security (its
SMTP server sends the mail; never a channel picked automatically) and the public URL is set (the
link in the mail points there). Both are changeable only with settings.manage.

* The request endpoint always answers the same way, whether or not the account exists, and the
  e-mail is sent after the response, so neither the answer nor its timing reveals accounts.
* Only active local accounts (with a password) get a mail. SSO accounts reset at their IdP.
* The link host: when the operator pins ``VEXORA_PUBLIC_URL`` in the environment, links always
  use it (an administrator with settings.manage cannot redirect them). Without a pin the
  ``public_url`` setting is used, and accounts holding privileged permissions get no mail at
  all: a settings.manage holder could otherwise point a Super Admin's reset link at a host
  they control. Such accounts are reset by another administrator (Users → Reset password).
* The token is 256 bits, stored as a SHA-256 hash, single use, valid for ``TOKEN_TTL``. A new
  request invalidates earlier tokens. Using it sets the password, clears a lockout and signs out
  every session. MFA is unchanged: the next sign-in still asks for the second factor.
"""

from __future__ import annotations

import html
import logging
import os
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import RequestContext
from vexora.api.errors import ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity import auth_service
from vexora.core.identity.models import PasswordResetToken, User
from vexora.core.rbac import service as rbac
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES
from vexora.core.security import passwords
from vexora.core.security.tokens import hash_token, new_token
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow

log = logging.getLogger("vexora.identity.password_reset")
TOKEN_TTL = timedelta(minutes=30)


PINNED_URL_ENV = "VEXORA_PUBLIC_URL"


def pinned_public_url() -> str | None:
    """The operator-pinned public URL (environment, not changeable in the UI), if valid."""
    from vexora.config import get_settings

    # The process environment first (read live), then the settings (also covers the .env file).
    raw = (os.environ.get(PINNED_URL_ENV) or get_settings().public_url or "").strip().rstrip("/")
    if not raw:
        return None
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        log.warning("%s is not an http(s) URL; ignored", PINNED_URL_ENV)
        return None
    return raw


async def link_base(db: AsyncSession) -> str | None:
    """Base URL of links in account e-mails and of SSO callbacks: the pin wins."""
    from vexora.integrations.notify import service as notify

    return pinned_public_url() or (await notify.settings(db))["public_url"] or None


async def availability(db: AsyncSession) -> dict[str, bool]:
    """What is configured; the feature is available only when all three are true."""
    from vexora.integrations.notify import service as notify

    sec = (await settings_service.load(db)).security
    return {
        "enabled": sec.self_service_password_reset,
        "mail_channel": await notify.account_mail_channel(db) is not None,
        "public_url": bool(await link_base(db)),
    }


async def available(db: AsyncSession) -> bool:
    return all((await availability(db)).values())


def _mail(name: str, link: str) -> tuple[str, str, str]:
    minutes = int(TOKEN_TTL.total_seconds() // 60)
    subject = "VEXORA: reset your password"
    text = (
        f"Hello {name},\n\n"
        "Someone (hopefully you) asked to reset the password of your VEXORA account.\n"
        f"Open this link within {minutes} minutes to choose a new password:\n\n{link}\n\n"
        "If you did not ask for this, ignore this e-mail: your password stays the same. "
        "Tell your VEXORA administrator if you keep receiving these messages.\n"
    )
    e_name, e_link = html.escape(name), html.escape(link, quote=True)
    body = (
        f"<p>Hello {e_name},</p>"
        "<p>Someone (hopefully you) asked to reset the password of your VEXORA account.</p>"
        f'<p><a href="{e_link}">Choose a new password</a> (valid for {minutes} minutes)</p>'
        "<p>If you did not ask for this, ignore this e-mail: your password stays the same. "
        "Tell your VEXORA administrator if you keep receiving these messages.</p>"
    )
    return subject, text, body


async def request_reset(db: AsyncSession, ctx: RequestContext, identifier: str) -> None:
    """Create a token and e-mail the link. Silent for unknown or ineligible accounts."""
    from vexora.integrations.notify import service as notify

    ident = identifier.strip().lower()[:320]
    if not await available(db):
        return
    user = await auth_service.find_user_by_identifier(db, ident)
    eligible = (
        user is not None
        and user.is_active
        and user.auth_source == "local"
        and user.password_hash is not None
    )
    pinned = pinned_public_url()
    if (
        eligible
        and user is not None
        and pinned is None
        and await rbac.assigned_permissions(db, user.id) & PRIVILEGED_PERMISSION_CODES
    ):
        # The link host would come from a setting a lower administrator controls.
        eligible = False
        reason = "privileged_needs_pinned_url"
    else:
        reason = "unknown_user" if user is None else "not_eligible"
    if user is None or not eligible:
        audit.record(
            db,
            category="authentication",
            action="auth.password_reset_request",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id if user else None,
            actor_label=user.email if user else ident,
            details={"reason": reason},
        )
        await db.commit()
        return
    now = utcnow()
    await db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    token = new_token()
    db.add(
        PasswordResetToken(
            id=uuid.uuid4(),
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=now + TOKEN_TTL,
            ip_address=ctx.ip,
        )
    )
    base = str(pinned or (await notify.settings(db))["public_url"]).rstrip("/")
    subject, text, body = _mail(user.full_name, f"{base}/login/reset#token={token}")
    outcome, reason = "success", None
    try:
        await notify.send_account_email(db, user.email, subject, text, body)
    except notify.ChannelError as exc:
        outcome, reason = "failure", str(exc)[:200]
        log.warning("password reset e-mail not sent: %s", reason)
    audit.record(
        db,
        category="authentication",
        action="auth.password_reset_request",
        outcome=outcome,
        ctx=ctx,
        actor_user_id=user.id,
        actor_label=user.email,
        resource_type="user",
        resource_id=user.id,
        details={"reason": reason} if reason else {},
    )
    await db.commit()


class InvalidResetToken(ValidationFailed):
    def __init__(self) -> None:
        super().__init__(
            "This reset link is invalid or has expired. Request a new one.",
            code="invalid_reset_token",
        )


async def complete_reset(
    db: AsyncSession, ctx: RequestContext, token: str, new_password: str
) -> None:
    now = utcnow()
    row = await db.scalar(
        select(PasswordResetToken)
        .where(PasswordResetToken.token_hash == hash_token(token.strip()))
        .with_for_update()
    )
    user = await db.get(User, row.user_id) if row else None
    if (
        row is None
        or user is None
        or row.used_at is not None
        or row.expires_at <= now
        or not user.is_active
        or user.auth_source != "local"
        or not await available(db)
    ):
        audit.record(
            db,
            category="authentication",
            action="auth.password_reset",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id if user else None,
            actor_label=user.email if user else None,
            details={"reason": "invalid_token"},
        )
        await db.commit()
        raise InvalidResetToken()
    sec = (await settings_service.load(db)).security
    problems = passwords.validate_password(
        new_password,
        passwords.PasswordPolicy(sec.password_min_length),
        username=user.username,
        email=user.email,
    )
    if user.password_hash and passwords.verify_password(user.password_hash, new_password):
        problems.append("New password must differ from the current password.")
    if problems:
        raise ValidationFailed(
            "Password does not meet the policy.",
            code="password_policy",
            details={"problems": problems},
        )
    user.password_hash = passwords.hash_password(new_password)
    user.must_change_password = False
    user.password_changed_at = now
    user.failed_login_count = 0
    user.locked_until = None
    row.used_at = now
    await db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    revoked = await auth_service.revoke_user_sessions(db, user.id, "password_reset")
    audit.record(
        db,
        category="authentication",
        action="auth.password_reset",
        ctx=ctx,
        actor_user_id=user.id,
        actor_label=user.email,
        resource_type="user",
        resource_id=user.id,
        details={"sessions_revoked": revoked, "method": "self_service"},
    )
    await db.commit()
