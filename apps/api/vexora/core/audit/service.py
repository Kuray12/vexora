"""Audit trail writer and query service."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor, RequestContext
from vexora.core.audit.models import AuditLog
from vexora.db.session import get_sessionmaker

log = logging.getLogger("vexora.audit")

# Keys whose values must never reach the audit log.
_REDACT = {"password", "new_password", "current_password", "secret", "token", "code", "mfa_secret"}


def _scrub(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[redacted]" if k.lower() in _REDACT else _scrub(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    if isinstance(value, uuid.UUID | datetime):
        return str(value)
    return value


def build_entry(
    *,
    category: str,
    action: str,
    outcome: str = "success",
    actor: Actor | None = None,
    ctx: RequestContext | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_label: str | None = None,
    resource_type: str | None = None,
    resource_id: str | uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    ctx = ctx or (actor.ctx if actor else RequestContext())
    return AuditLog(
        category=category,
        action=action,
        outcome=outcome,
        actor_user_id=actor_user_id or (actor.user_id if actor else None),
        actor_label=actor_label or (actor.label if actor else None),
        actor_ip=ctx.ip,
        user_agent=ctx.user_agent,
        request_id=ctx.request_id,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=_scrub(details or {}),
    )


def record(db: AsyncSession, **kwargs: Any) -> AuditLog:
    """Add an audit entry to the caller's transaction (commits with the change)."""
    entry = build_entry(**kwargs)
    db.add(entry)
    return entry


async def record_now(**kwargs: Any) -> None:
    """Write an audit entry in its own transaction.

    Used for events that must persist even when the request's own transaction
    is rolled back (e.g. access denials). Failure to audit is logged loudly
    but does not mask the original response.
    """
    try:
        async with get_sessionmaker()() as s:
            s.add(build_entry(**kwargs))
            await s.commit()
    except Exception:
        log.exception("failed to write audit entry", extra={"action": kwargs.get("action")})


def query(
    *,
    category: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    search: str | None = None,
) -> Select[tuple[AuditLog]]:
    stmt = select(AuditLog)
    if category:
        stmt = stmt.where(AuditLog.category == category)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if actor_user_id:
        stmt = stmt.where(AuditLog.actor_user_id == actor_user_id)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if resource_id:
        stmt = stmt.where(AuditLog.resource_id == resource_id)
    if since:
        stmt = stmt.where(AuditLog.occurred_at >= since)
    if until:
        stmt = stmt.where(AuditLog.occurred_at < until)
    if search:
        like = f"%{search.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                AuditLog.actor_label.ilike(like),
                AuditLog.action.ilike(like),
                AuditLog.resource_id.ilike(like),
            )
        )
    return stmt


async def count(db: AsyncSession, stmt: Select[Any]) -> int:
    return int(
        await db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    )
