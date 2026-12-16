"""Data retention: periodic, audited removal of data older than the configured periods.

Every period is off (0 = keep forever) until an administrator sets it in General
Settings. Evidence is never purged by retention: alerts linked to an investigation,
an incident or a response action are kept, and incident evidence and its objects are
immutable.

With ``archive_to_storage`` on, data past its period is first sent to the active storage
provider (encrypted, see ``vexora.core.archive``) and deleted only after the upload
succeeded. Without a working provider nothing is deleted in that mode.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, delete, exists, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.core import archive
from vexora.core.audit import chain
from vexora.core.audit import service as audit
from vexora.core.settings import service as settings
from vexora.db.base import utcnow

log = logging.getLogger("vexora.retention")
SYSTEM = Actor.system("retention")


# --------------------------------------------------------------------------- datasets
# Each dataset: (table, condition, order column, time key) for a cutoff.


def _closed_alerts(cutoff: Any) -> tuple[Any, Any, Any, str]:
    from vexora.automation.response.models import ResponseAction
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents.models import IncidentLink
    from vexora.soc_operations.investigations.models import InvestigationAlert

    t = Alert.__table__
    where = and_(
        t.c.status.in_(("resolved", "false_positive")),
        t.c.event_time < cutoff,
        ~exists().where(InvestigationAlert.alert_id == t.c.id),
        ~exists().where(IncidentLink.kind == "alert", IncidentLink.ref_id == t.c.id),
        ~exists().where(ResponseAction.alert_id == t.c.id),
    )
    return t, where, t.c.event_time, "event_time"


def _copilot(cutoff: Any) -> tuple[Any, Any, Any, str]:
    from vexora.ai_intelligence.copilot.models import CopilotConversation

    t = CopilotConversation.__table__
    return t, t.c.updated_at < cutoff, t.c.updated_at, "updated_at"


def _hunts(cutoff: Any) -> tuple[Any, Any, Any, str]:
    from vexora.threat_intelligence.hunting.models import HuntRun

    t = HuntRun.__table__
    return t, t.c.created_at < cutoff, t.c.created_at, "created_at"


async def _with_messages(db: AsyncSession, rows: list[dict[str, Any]]) -> None:
    """Copilot conversations are archived with their messages (deleted with them)."""
    from vexora.ai_intelligence.copilot.models import CopilotMessage

    m = CopilotMessage.__table__
    msgs = (
        await db.execute(
            select(m)
            .where(m.c.conversation_id.in_([r["id"] for r in rows]))
            .order_by(m.c.created_at)
        )
    ).mappings()
    by_conv: dict[Any, list[dict[str, Any]]] = {}
    for x in msgs:
        by_conv.setdefault(x["conversation_id"], []).append(dict(x))
    for r in rows:
        r["messages"] = by_conv.get(r["id"], [])


DATASETS = (
    ("closed_alerts", "closed_alert_days", _closed_alerts, None),
    ("copilot_conversations", "copilot_days", _copilot, _with_messages),
    ("hunt_runs", "hunt_run_days", _hunts, None),
)


# --------------------------------------------------------------------------- run


async def _audit_archived(db: AsyncSession, days: int, actor: Actor) -> dict[str, int]:
    """Archive the audit-log prefix older than ``days``, then purge exactly that prefix."""
    from vexora.core.audit.models import AuditLog

    days = max(chain.MIN_RETENTION_DAYS, int(days))
    cutoff = utcnow() - timedelta(days=days)
    newest_kept = await db.scalar(
        text("SELECT min(seq) FROM audit_logs WHERE occurred_at >= :c"), {"c": cutoff}
    )
    if newest_kept is None:
        return {"deleted": 0, "archives": 0}
    t = AuditLog.__table__
    last: int | None = None
    archives = 0
    for _ in range(archive.MAX_BATCHES_PER_DATASET):
        cond = (
            t.c.seq < newest_kept if last is None else and_(t.c.seq < newest_kept, t.c.seq > last)
        )
        rows = [
            dict(r)
            for r in (
                await db.execute(select(t).where(cond).order_by(t.c.seq).limit(archive.BATCH))
            ).mappings()
        ]
        if not rows:
            break
        await archive.store_batch(
            db,
            actor,
            "audit_logs",
            rows,
            time_key="occurred_at",
            criteria={"older_than_days": days, "cutoff": cutoff.isoformat()},
        )
        await db.commit()
        archives += 1
        last = int(rows[-1]["seq"])
    if last is None:
        return {"deleted": 0, "archives": 0}
    res = await chain.purge_before(db, days, actor, max_seq=last)
    return {"deleted": int(res["deleted"]), "archives": archives}


async def run(db: AsyncSession, actor: Actor = SYSTEM) -> dict[str, Any]:
    r = (await settings.load(db)).retention
    expired: dict[str, Any] | None = None
    if r.archive_days:  # archives past their own period (independent of the mode)
        try:
            expired = await archive.expire(db, actor, r.archive_days)
        except Exception as exc:
            await db.rollback()
            log.warning("retention archive expiry failed: %s", str(exc)[:300])
            expired = {"error": str(exc)[:300]}
    out = await _run(db, r, actor)
    if expired and (expired.get("deleted") or expired.get("failed") or expired.get("error")):
        out["archives_expired"] = expired
    return out


async def _run(db: AsyncSession, r: Any, actor: Actor) -> dict[str, Any]:
    if r.archive_to_storage:
        return await _run_archiving(db, r, actor)
    out: dict[str, Any] = {}
    for key, field, dataset, _ in DATASETS:
        days = getattr(r, field)
        if days:
            t, where, _, _ = dataset(utcnow() - timedelta(days=days))
            out[key] = int((await db.execute(delete(t).where(where))).rowcount or 0)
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


async def _run_archiving(db: AsyncSession, r: Any, actor: Actor) -> dict[str, Any]:
    out: dict[str, Any] = {}
    archived: dict[str, int] = {}
    errors: dict[str, str] = {}
    c = await archive.provider(db)
    if c is None:
        if any(getattr(r, f) for _, f, _, _ in DATASETS) or r.audit_days:
            audit.record(
                db,
                category="configuration",
                action="retention.skipped",
                outcome="failure",
                actor=actor,
                details={"reason": "archive is on but no storage provider is enabled and tested"},
            )
            await db.commit()
        return {"skipped": "no storage provider: nothing was deleted"}
    provider_name = c.name  # read now: a rollback after a failed upload expires the row
    for key, field, dataset, enrich in DATASETS:
        days = getattr(r, field)
        if not days:
            continue
        cutoff = utcnow() - timedelta(days=days)
        t, where, order, time_key = dataset(cutoff)
        try:
            res = await archive.archive_and_delete(
                db,
                actor,
                key,
                table=t,
                where=where,
                order=order,
                time_key=time_key,
                criteria={"older_than_days": days, "cutoff": cutoff.isoformat()},
                enrich=enrich,
            )
        except Exception as exc:  # upload failed: what was not uploaded is not deleted
            await db.rollback()
            log.warning("retention archive failed for %s: %s", key, str(exc)[:300])
            errors[key] = str(exc)[:300]
            continue
        out[key] = res["deleted"]
        archived[key] = res["archives"]
    if r.audit_days:
        try:
            res = await _audit_archived(db, r.audit_days, actor)
            out["audit_logs"] = res["deleted"]
            archived["audit_logs"] = res["archives"]
        except Exception as exc:
            await db.rollback()
            log.warning("retention archive failed for audit_logs: %s", str(exc)[:300])
            errors["audit_logs"] = str(exc)[:300]
    if any(out.values()) or errors:
        audit.record(
            db,
            category="configuration",
            action="retention.purge",
            outcome="failure" if errors else "success",
            actor=actor,
            details={
                "deleted": out,
                "archives": archived,
                "provider": provider_name,
                "errors": errors,
            },
        )
        await db.commit()
    if errors:
        out["errors"] = errors
    out["archived_to"] = provider_name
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
    # Claim this day's run before starting: the archive mode commits per batch, which
    # releases the transaction lock, and another worker must not run it twice.
    audit.record(
        db,
        category="configuration",
        action="retention.checked",
        actor=SYSTEM,
        details={"started": utcnow().isoformat()},
    )
    await db.commit()
    out = await run(db)
    log.info("retention run", extra={"deleted": out})
    return out
