"""Telegram bot configuration and chat linking."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.telegram import service
from vexora.api.errors import NotFound, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/telegram-bot", tags=["telegram"])
DB = Annotated[AsyncSession, Depends(get_db)]
USE = require_permission("alerts.read")
MANAGE = require_permission("settings.manage")


def _mask(chat: str) -> str:
    return f"…{chat[-4:]}"


@router.get("")
async def get_bot(db: DB, auth: AuthContext = Depends(USE)) -> dict[str, Any]:
    row = await service.load(db)
    cfg = (row.value or {}) if row else {}
    admin = "settings.manage" in auth.permissions
    me = str(auth.actor.user_id)
    links = [
        {
            "chat": c if admin else _mask(c),
            "mine": v["user_id"] == me,
            **({"user_id": v["user_id"]} if admin else {}),
            "telegram": v.get("telegram"),
            "linked_at": v.get("linked_at"),
        }
        for c, v in (cfg.get("links") or {}).items()
        if admin or v["user_id"] == me
    ]
    return {
        "configured": bool(cfg.get("token_enc")),
        "enabled": bool(cfg.get("enabled")),
        "bot_username": cfg.get("bot_username"),
        "links": links,
        "can_manage": admin,
    }


class BotIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    token: str | None = Field(default=None, min_length=20, max_length=200)


@router.put("")
async def put_bot(body: BotIn, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    from vexora.core.settings.models import SystemSetting

    row = await service.load(db, lock=True)
    cfg = dict((row.value or {}) if row else {})
    if body.token:
        try:
            me = await service.call(body.token.strip(), "getMe", {})
        except Exception as exc:
            raise ValidationFailed(
                "Telegram did not accept this bot token (getMe failed)."
            ) from exc
        cfg.update(
            token_enc=crypto.encrypt(body.token.strip(), purpose=service.PURPOSE),
            bot_username=str((me.get("result") or {}).get("username") or "")[:64],
            offset=0,
            links={},  # a new bot starts without linked chats
        )
    if body.enabled and not cfg.get("token_enc"):
        raise ValidationFailed("Enter the bot token first.")
    cfg["enabled"] = body.enabled
    if row is None:
        db.add(SystemSetting(key=service.KEY, value=cfg, updated_by_id=auth.actor.user_id))
    else:
        row.value, row.updated_by_id = cfg, auth.actor.user_id
    audit.record(
        db,
        category="settings",
        action="telegram.configure",
        actor=auth.actor,
        resource_type="telegram_bot",
        resource_id=service.KEY,
        details={
            "enabled": body.enabled,
            "token_changed": bool(body.token),
            "bot": cfg.get("bot_username"),
        },
    )
    await db.commit()
    return {"enabled": cfg["enabled"], "bot_username": cfg.get("bot_username")}


@router.post("/link-code", status_code=status.HTTP_201_CREATED)
async def link_code(db: DB, auth: AuthContext = Depends(USE)) -> dict[str, Any]:
    """One-time code (10 minutes) to link a private Telegram chat to the current user."""
    row = await service.load(db, lock=True)
    cfg = dict((row.value or {}) if row else {})
    if not cfg.get("enabled"):
        raise ValidationFailed("The Telegram bot is not enabled.")
    now = utcnow()
    me = str(auth.actor.user_id)
    codes = {
        h: v
        for h, v in (cfg.get("codes") or {}).items()
        if v["user_id"] != me and v["expires"] > now.isoformat()
    }
    code = service.new_code()
    expires = now + service.CODE_TTL
    codes[service.code_hash(code)] = {"user_id": me, "expires": expires.isoformat()}
    row.value = {**cfg, "codes": codes}
    await db.commit()
    return {"code": code, "expires_at": expires, "bot_username": cfg.get("bot_username")}


@router.delete("/links/{chat}", status_code=status.HTTP_204_NO_CONTENT)
async def unlink(chat: str, db: DB, auth: AuthContext = Depends(USE)) -> None:
    row = await service.load(db, lock=True)
    cfg = dict((row.value or {}) if row else {})
    links = dict(cfg.get("links") or {})
    me = str(auth.actor.user_id)
    admin = "settings.manage" in auth.permissions
    key = (
        chat
        if chat in links
        else next((c for c, v in links.items() if v["user_id"] == me and _mask(c) == chat), None)
    )
    if key is None:
        raise NotFound("Link not found")
    if not admin and links[key]["user_id"] != me:
        raise PermissionDenied("You can only remove your own links.")
    links.pop(key)
    row.value = {**cfg, "links": links}
    audit.record(
        db,
        category="settings",
        action="telegram.unlink",
        actor=auth.actor,
        resource_type="telegram_chat",
        resource_id=_mask(key),
        details={},
    )
    await db.commit()
