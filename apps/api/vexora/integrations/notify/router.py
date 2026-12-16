"""Notification channels: Telegram, Email, Slack, Discord."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.notify import service
from vexora.integrations.notify.models import NotificationChannel, NotificationDelivery

router = APIRouter(prefix="/notifications", tags=["notifications"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("integrations.read")
CREATE = require_permission("integrations.create")
UPDATE = require_permission("integrations.update")
DELETE = require_permission("integrations.delete")
# public_url is the base of password-reset and SSO callback links: a platform setting.
SETTINGS_MANAGE = require_permission("settings.manage")


class ChannelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    name: str = Field(min_length=2, max_length=120)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = Field(default=None, max_length=600)  # webhook URL / SMTP password
    rules: dict[str, Any] = Field(default_factory=dict)


class ChannelPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=120)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secret: str | None = Field(default=None, max_length=600)
    rules: dict[str, Any] | None = None
    confirm_name: str | None = Field(default=None, max_length=120)


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_url: str | None = Field(default=None, max_length=300)


def _out(c: NotificationChannel, stats: dict[str, int]) -> dict[str, Any]:
    return {
        "id": str(c.id),
        "kind": c.kind,
        "name": c.name,
        "enabled": c.enabled,
        "config": c.config,
        "rules": service.parse_rules(c.rules),
        "has_secret": bool(c.secret_enc),
        "last_sent_at": c.last_sent_at,
        "last_error": c.last_error,
        "sent_7d": stats.get(f"{c.id}:sent", 0),
        "failed_7d": stats.get(f"{c.id}:failed", 0),
        "pending": stats.get(f"{c.id}:pending", 0),
    }


def _audit(
    db: AsyncSession, auth: AuthContext, c: NotificationChannel, action: str, **d: Any
) -> None:
    audit.record(
        db,
        category="integrations",
        action=f"notification.{action}",
        actor=auth.actor,
        resource_type="notification_channel",
        resource_id=c.id,
        details={"name": c.name, "kind": c.kind, **d},  # never the secret
    )


async def _get(db: AsyncSession, cid: uuid.UUID) -> NotificationChannel:
    c = await db.get(NotificationChannel, cid)
    if c is None:
        raise NotFound("Notification channel not found.")
    return c


def _check(kind: str, config: dict[str, Any], secret: str | None, existing: bool) -> dict[str, Any]:
    try:
        return service.validate_channel(kind, config, secret, existing_secret=existing)
    except service.ChannelError as exc:
        raise ValidationFailed(str(exc)) from exc


def _rules(raw: dict[str, Any]) -> dict[str, Any]:
    try:
        return service.parse_rules(raw)
    except service.ChannelError as exc:
        raise ValidationFailed(str(exc)) from exc


@router.get("")
async def overview(db: DB, _: AuthContext = Depends(READ)) -> dict[str, Any]:
    since = utcnow() - timedelta(days=7)
    stats = {
        f"{cid}:{st}": int(n)
        for cid, st, n in (
            await db.execute(
                select(NotificationDelivery.channel_id, NotificationDelivery.status, func.count())
                .where(NotificationDelivery.created_at >= since)
                .group_by(NotificationDelivery.channel_id, NotificationDelivery.status)
            )
        ).all()
    }
    rows = (await db.scalars(select(NotificationChannel).order_by(NotificationChannel.name))).all()
    return {
        "settings": await service.settings(db),
        "events": [{"key": k, "label": v} for k, v in service.EVENTS.items()],
        "severities": service.SEV_ORDER,
        "channels": [_out(c, stats) for c in rows],
    }


@router.put("/settings")
async def put_settings(
    body: SettingsIn, db: DB, auth: AuthContext = Depends(SETTINGS_MANAGE)
) -> dict[str, Any]:
    from vexora.core.settings.models import SystemSetting

    url = (body.public_url or "").strip().rstrip("/") or None
    if (url and not (url.startswith("https://") or url.startswith("http://"))) or (
        url and " " in url
    ):
        raise ValidationFailed(
            "Enter the address analysts use to open VEXORA, e.g. https://vexora.example.com"
        )
    row = await db.get(SystemSetting, service.SETTINGS_KEY)
    if row is None:
        row = SystemSetting(key=service.SETTINGS_KEY, value={})
        db.add(row)
    row.value, row.updated_by_id, row.updated_at = {"public_url": url}, auth.actor.user_id, utcnow()
    audit.record(
        db,
        category="integrations",
        action="notification.settings",
        actor=auth.actor,
        resource_type="system_setting",
        resource_id=None,
        details={"public_url": url},
    )
    await db.commit()
    return {"public_url": url}


@router.post("/channels", status_code=status.HTTP_201_CREATED)
async def create_channel(
    body: ChannelIn, db: DB, auth: AuthContext = Depends(CREATE)
) -> dict[str, Any]:
    cfg = _check(body.kind, body.config, body.secret, False)
    c = NotificationChannel(
        id=uuid.uuid4(),
        kind=body.kind,
        name=body.name.strip(),
        enabled=body.enabled,
        config=cfg,
        rules=_rules(body.rules),
        secret_enc=crypto.encrypt(body.secret.strip(), purpose=service.PURPOSE)
        if body.secret
        else None,
    )
    db.add(c)
    _audit(db, auth, c, "create", rules=c.rules)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise Conflict("A notification channel with this name already exists.") from exc
    return _out(c, {})


@router.patch("/channels/{cid}")
async def update_channel(
    cid: uuid.UUID, body: ChannelPatch, db: DB, auth: AuthContext = Depends(UPDATE)
) -> dict[str, Any]:
    c = await _get(db, cid)
    sensitive = any(v is not None for v in (body.name, body.config, body.secret, body.rules))
    if sensitive and (body.confirm_name or "").strip() != c.name:
        raise ValidationFailed(
            "Type the channel's name exactly to confirm this change.", code="confirm_name_required"
        )
    if (body.config is not None or body.secret is not None) and (
        await service.account_mail_channel_id(db) == c.id
        and "settings.manage" not in auth.permissions
    ):
        # This channel sends password-reset links; its server is a platform setting.
        raise PermissionDenied(
            "This channel sends account e-mail (Settings → Security); changing its server or "
            "password needs settings.manage.",
            code="account_mail_channel",
        )
    changed: list[str] = []
    if body.config is not None or body.secret is not None:
        cfg = _check(
            c.kind,
            body.config if body.config is not None else c.config,
            body.secret,
            bool(c.secret_enc),
        )
        if (
            c.kind == "email"
            and c.secret_enc
            and not body.secret
            and any(cfg.get(k) != (c.config or {}).get(k) for k in ("smtp_host", "smtp_port"))
        ):
            # Never send the stored SMTP password to a server it was not entered for.
            raise ValidationFailed(
                "Re-enter the SMTP password when changing the server or port.",
                code="secret_required",
            )
        c.config = cfg
        changed.append("config")
    if body.secret:
        c.secret_enc = crypto.encrypt(body.secret.strip(), purpose=service.PURPOSE)
        changed.append("secret")
    if body.rules is not None:
        c.rules = _rules(body.rules)
        changed.append("rules")
    if body.name is not None:
        c.name = body.name.strip()
        changed.append("name")
    if body.enabled is not None:
        c.enabled = body.enabled
        changed.append("enabled")
    c.updated_at = utcnow()
    _audit(db, auth, c, "update", changed=changed, rules=c.rules, enabled=c.enabled)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise Conflict("A notification channel with this name already exists.") from exc
    return _out(c, {})


@router.delete("/channels/{cid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_channel(
    cid: uuid.UUID,
    db: DB,
    confirm_name: str = Query(default="", max_length=120),
    auth: AuthContext = Depends(DELETE),
) -> None:
    c = await _get(db, cid)
    if confirm_name.strip() != c.name:
        raise ValidationFailed(
            "Type the channel's name exactly to confirm.", code="confirm_name_required"
        )
    _audit(db, auth, c, "delete")
    await db.delete(c)
    await db.commit()


SAMPLE = {
    "event": "test",
    "event_label": "Test notification",
    "severity": "high",
    "path": "/alerts",
    "title": "VEXORA test: brute force followed by a successful login on web-01",
    "facts": [["Asset", "web-01"], ["Source", "SIEM · rule 5712"], ["Event time", "sample data"]],
    "verdict": "True positive",
    "confidence": "high",
    "rationale": "Sample text: 42 failed SSH logins from one address (A1-A3) were followed by a "
    "successful login for the same account (A4) within two minutes.",
    "summary": "This is a test message from VEXORA so you can check formatting and delivery. "
    "No real alert is involved.",
    "findings": [
        "Sample finding: repeated authentication failures from one source",
        "Sample finding: successful login immediately afterwards",
    ],
    "next_steps": [
        "Sample step: confirm the login with the account owner",
        "Sample step: block the source address if the login is not recognised",
    ],
}


@router.post("/channels/{cid}/test")
async def test_channel(
    cid: uuid.UUID, db: DB, auth: AuthContext = Depends(UPDATE)
) -> dict[str, Any]:
    c = await _get(db, cid)
    try:
        await service.send(db, c, {**SAMPLE, "at": utcnow().isoformat()})
        ok, error = True, None
        c.last_sent_at, c.last_error = utcnow(), None
    except Exception as exc:
        ok = False
        error = str(exc)[:300] if isinstance(exc, service.ChannelError) else f"{type(exc).__name__}"
        c.last_error = error
    _audit(db, auth, c, "test", ok=ok)
    await db.commit()
    return {"ok": ok, "error": error}


@router.get("/deliveries")
async def deliveries(
    db: DB, _: AuthContext = Depends(READ), limit: int = Query(default=50, ge=1, le=200)
) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(NotificationDelivery, NotificationChannel.name, NotificationChannel.kind)
            .join(NotificationChannel, NotificationChannel.id == NotificationDelivery.channel_id)
            .order_by(NotificationDelivery.created_at.desc())
            .limit(limit)
        )
    ).all()
    return [
        {
            "id": str(d.id),
            "channel": name,
            "kind": kind,
            "event": d.event,
            "title": d.title,
            "severity": d.severity,
            "status": d.status,
            "attempts": d.attempts,
            "error": d.error,
            "created_at": d.created_at,
            "sent_at": d.sent_at,
        }
        for d, name, kind in rows
    ]
