"""Data retention: periodic, audited purge of data older than the configured periods.

Every period is off (0 = keep forever) until an administrator sets it in General
Settings. Evidence is never purged by retention: alerts linked to an investigation,
an incident or a response action are kept, and incident evidence and its objects are
immutable.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, exists, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.core.audit import chain
from vexora.core.audit import service as audit
from vexora.core.settings import service as settings
from vexora.db.base import utcnow

log = logging.getLogger("vexora.retention")
SYSTEM = Actor.system("retention")


async def _closed_alerts(db: AsyncSession, days: int) -> int:
    from vexora.automation.response.models import ResponseAction
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents.models import IncidentLink
    from vexora.soc_operations.investigations.models import InvestigationAlert

    cutoff = utcnow() - timedelta(days=days)
    stmt = delete(Alert).where(
        Alert.status.in_(("resolved", "false_positive")),
        Alert.event_time < cutoff,
        ~exists().where(InvestigationAlert.alert_id == Alert.id),
        ~exists().where(IncidentLink.kind == "alert", IncidentLink.ref_id == Alert.id),
        ~exists().where(ResponseAction.alert_id == Alert.id),
    )
    return int((await db.execute(stmt)).rowcount or 0)


async def _copilot(db: AsyncSession, days: int) -> int:
    from vexora.ai_intelligence.copilot.models import CopilotConversation

    cutoff = utcnow() - timedelta(days=days)
    return int(
        (
            await db.execute(
                delete(CopilotConversation).where(CopilotConversation.updated_at < cutoff)
            )
        ).rowcount
        or 0
    )


async def _hunts(db: AsyncSession, days: int) -> int:
    from vexora.threat_intelligence.hunting.models import HuntRun

    cutoff = utcnow() - timedelta(days=days)
    return int((await db.execute(delete(HuntRun).where(HuntRun.created_at < cutoff))).rowcount or 0)


async def run(db: AsyncSession, actor: Actor = SYSTEM) -> dict[str, Any]:
    r = (await settings.load(db)).retention
    out: dict[str, Any] = {}
    for key, days, fn in (
        ("closed_alerts", r.closed_alert_days, _closed_alerts),
        ("copilot_conversations", r.copilot_days, _copilot),
        ("hunt_runs", r.hunt_run_days, _hunts),
    ):
        if days:
            out[key] = await fn(db, days)
    if any(out.values()):
        audit.record(
            db,
            category="configuration",
            action="retention.purge",
            actor=actor,
            details={"deleted": out},
        )
    await db.commit()
    if r.audit_days:
        out["audit_logs"] = (await chain.purge_before(db, r.audit_days, actor))["deleted"]
    return out


async def run_if_due(db: AsyncSession) -> dict[str, Any] | None:
    """Worker hook: at most once per 24 h across all workers (advisory lock + last run)."""
    got = await db.scalar(text("SELECT pg_try_advisory_xact_lock(735201912)"))
    if not got:
        return None
    from vexora.core.audit.models import AuditLog

    last = await db.scalar(
        select(AuditLog.occurred_at)
        .where(AuditLog.action == "retention.checked")
        .order_by(AuditLog.seq.desc())
        .limit(1)
    )
    if last and last > utcnow() - timedelta(hours=24):
        return None
    out = await run(db)
    audit.record(
        db,
        category="configuration",
        action="retention.checked",
        actor=SYSTEM,
        details={"deleted": out},
    )
    await db.commit()
    log.info("retention run", extra={"deleted": out})
    return out
