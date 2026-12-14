"""Investigation lifecycle and its effects on linked alerts."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, NotFound, PermissionDenied
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import SEVERITIES, Alert
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationAnalysis,
    InvestigationEntry,
)

MAX_ALERTS = 200
MAX_QUEUED_PER_INVESTIGATION = 3
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # critical=0


def ref(inv: Investigation) -> str:
    return f"INV-{inv.number:04d}"


def entry(
    db: AsyncSession,
    inv: Investigation,
    actor: Actor | None,
    kind: str,
    body: str | None = None,
    **data: Any,
) -> None:
    db.add(
        InvestigationEntry(
            id=uuid.uuid4(),
            investigation_id=inv.id,
            author_id=actor.user_id if actor else None,
            kind=kind,
            body=body,
            data=data,
        )
    )
    inv.updated_at = utcnow()


def _audit(db: AsyncSession, actor: Actor, inv: Investigation, action: str, **details: Any) -> None:
    audit.record(
        db,
        category="investigations",
        action=f"investigation.{action}",
        actor=actor,
        resource_type="investigation",
        resource_id=inv.id,
        details={"ref": ref(inv), **details},
    )


async def _alerts(db: AsyncSession, ids: list[uuid.UUID]) -> list[Alert]:
    rows = list((await db.scalars(select(Alert).where(Alert.id.in_(ids)))).all())
    if len(rows) != len(set(ids)):
        raise NotFound("One or more alerts were not found.")
    return rows


async def _mark_investigating(
    db: AsyncSession, actor: Actor, inv: Investigation, alerts: list[Alert]
) -> int:
    """Alerts pulled into an investigation move to 'investigating'.

    Only when the acting user may update alerts (``alerts.update``).
    """
    if "alerts.update" not in actor.permissions:
        return 0
    ids = [a.id for a in alerts if a.status in ("new", "triaged")]
    if ids:
        await db.execute(
            update(Alert)
            .where(Alert.id.in_(ids))
            .values(
                status="investigating",
                status_updated_at=utcnow(),
                status_updated_by_id=actor.user_id,
                status_reason=f"added to investigation {ref(inv)}",
            )
        )
    return len(ids)


async def create(
    db: AsyncSession,
    actor: Actor,
    *,
    title: str,
    description: str | None,
    alert_ids: list[uuid.UUID],
    severity: str | None,
) -> Investigation:
    alerts = await _alerts(db, alert_ids) if alert_ids else []
    if not severity:
        severity = min(
            (a.severity for a in alerts), key=lambda s: SEV_RANK.get(s, 9), default="medium"
        )
    inv = Investigation(
        id=uuid.uuid4(),
        title=title.strip(),
        description=(description or "").strip() or None,
        status="open",
        severity=severity,
        assignee_id=actor.user_id,
        created_by_id=actor.user_id,
    )
    db.add(inv)
    await db.flush()  # assigns the number
    for a in alerts:
        db.add(
            InvestigationAlert(investigation_id=inv.id, alert_id=a.id, added_by_id=actor.user_id)
        )
    entry(db, inv, actor, "created", None, alerts=[str(a.id) for a in alerts])
    moved = await _mark_investigating(db, actor, inv, alerts)
    _audit(db, actor, inv, "create", title=inv.title, alerts=len(alerts), alerts_moved=moved)
    await db.commit()
    return inv


async def add_alerts(
    db: AsyncSession, actor: Actor, inv: Investigation, ids: list[uuid.UUID]
) -> int:
    _editable(inv)
    alerts = await _alerts(db, ids)
    existing = int(
        await db.scalar(
            select(func.count())
            .select_from(InvestigationAlert)
            .where(InvestigationAlert.investigation_id == inv.id)
        )
        or 0
    )
    if existing + len(alerts) > MAX_ALERTS:
        raise Conflict(
            f"An investigation can hold at most {MAX_ALERTS} alerts.", code="too_many_alerts"
        )
    res = await db.execute(
        insert(InvestigationAlert)
        .values(
            [
                {"investigation_id": inv.id, "alert_id": a.id, "added_by_id": actor.user_id}
                for a in alerts
            ]
        )
        .on_conflict_do_nothing()
        .returning(InvestigationAlert.alert_id)
    )
    added = set(res.scalars().all())
    if added:
        new = [a for a in alerts if a.id in added]
        entry(
            db,
            inv,
            actor,
            "alert_added",
            None,
            alerts=[str(a.id) for a in new],
            titles=[a.title for a in new][:20],
        )
        await _mark_investigating(db, actor, inv, new)
        _audit(db, actor, inv, "alerts_added", count=len(new))
        await db.commit()
    return len(added)


async def remove_alert(
    db: AsyncSession, actor: Actor, inv: Investigation, alert_id: uuid.UUID
) -> None:
    _editable(inv)
    res = await db.execute(
        delete(InvestigationAlert).where(
            InvestigationAlert.investigation_id == inv.id, InvestigationAlert.alert_id == alert_id
        )
    )
    if not res.rowcount:
        raise NotFound("This alert is not linked to the investigation.")
    entry(db, inv, actor, "alert_removed", None, alerts=[str(alert_id)])
    _audit(db, actor, inv, "alert_removed", alert_id=str(alert_id))
    await db.commit()


def _editable(inv: Investigation) -> None:
    if inv.status == "closed":
        raise Conflict("The investigation is closed. Reopen it first.", code="investigation_closed")


async def update_fields(
    db: AsyncSession, actor: Actor, inv: Investigation, changes: dict[str, Any]
) -> None:
    diff: dict[str, Any] = {}
    for k in ("title", "description", "severity"):
        if k in changes and changes[k] != getattr(inv, k):
            diff[k] = {"before": getattr(inv, k), "after": changes[k]}
            setattr(inv, k, changes[k])
    if "assignee_id" in changes and changes["assignee_id"] != inv.assignee_id:
        diff["assignee_id"] = {"before": str(inv.assignee_id), "after": str(changes["assignee_id"])}
        inv.assignee_id = changes["assignee_id"]
        entry(
            db,
            inv,
            actor,
            "assignment",
            None,
            assignee_id=str(inv.assignee_id) if inv.assignee_id else None,
        )
    if "status" in changes and changes["status"] != inv.status:
        new = changes["status"]
        if new == "concluded":
            raise Conflict("Use 'Conclude' to set a verdict.", code="use_conclude")
        if new == "closed" and inv.status != "concluded":
            raise Conflict("Conclude the investigation before closing it.", code="not_concluded")
        diff["status"] = {"before": inv.status, "after": new}
        entry(db, inv, actor, "status_change", changes.get("reason"), before=inv.status, after=new)
        if new in ("open", "in_progress") and inv.status in ("concluded", "closed"):
            inv.closed_at = None  # reopened; verdict kept until a new conclusion
        if new == "closed":
            inv.closed_at = utcnow()
        inv.status = new
    if diff:
        inv.updated_at = utcnow()
        _audit(db, actor, inv, "update", changes=diff)
        await db.commit()


async def add_note(db: AsyncSession, actor: Actor, inv: Investigation, body: str) -> None:
    _editable(inv)
    entry(db, inv, actor, "note", body.strip())
    if inv.status == "open":
        inv.status = "in_progress"
    await db.commit()


async def conclude(
    db: AsyncSession,
    actor: Actor,
    inv: Investigation,
    *,
    verdict: str,
    conclusion: str,
    apply_to_alerts: bool,
) -> int:
    _editable(inv)
    applied = 0
    if apply_to_alerts:
        if "alerts.close" not in actor.permissions:
            raise PermissionDenied(
                "Closing the linked alerts requires the alerts.close permission."
            )
        status = "false_positive" if verdict == "false_positive" else "resolved"
        ids = (
            await db.scalars(
                select(InvestigationAlert.alert_id).where(
                    InvestigationAlert.investigation_id == inv.id
                )
            )
        ).all()
        res = await db.execute(
            update(Alert)
            .where(Alert.id.in_(ids), Alert.status != status)
            .values(
                status=status,
                status_updated_at=utcnow(),
                status_updated_by_id=actor.user_id,
                status_reason=(
                    f"{ref(inv)} concluded: {verdict.replace('_', ' ')}. {conclusion[:500]}"
                ),
            )
        )
        applied = res.rowcount or 0
    inv.status, inv.verdict, inv.conclusion, inv.concluded_at = (
        "concluded",
        verdict,
        conclusion,
        utcnow(),
    )
    inv.verdict_source = "analyst"
    entry(db, inv, actor, "conclusion", conclusion, verdict=verdict, alerts_updated=applied)
    _audit(db, actor, inv, "conclude", verdict=verdict, alerts_updated=applied)
    from vexora.integrations.notify import service as notify

    await notify.safe(notify.case_verdict(db, inv, "analyst"))
    await db.commit()
    return applied


async def request_ai(
    db: AsyncSession,
    actor: Actor,
    inv: Investigation,
    kind: str,
    question: str | None = None,
) -> InvestigationAnalysis:
    _editable(inv)
    pending = int(
        await db.scalar(
            select(func.count())
            .select_from(InvestigationAnalysis)
            .where(
                InvestigationAnalysis.investigation_id == inv.id,
                InvestigationAnalysis.status.in_(["queued", "running"]),
            )
        )
        or 0
    )
    if pending >= MAX_QUEUED_PER_INVESTIGATION:
        raise Conflict(
            "AI work for this investigation is already queued; wait for it to finish.",
            code="ai_busy",
        )
    job = InvestigationAnalysis(
        id=uuid.uuid4(),
        investigation_id=inv.id,
        kind=kind,
        question=question,
        status="queued",
        requested_by_id=actor.user_id,
    )
    db.add(job)
    if kind == "copilot":
        entry(db, inv, actor, "copilot_question", question, analysis_id=str(job.id))
    if inv.status == "open":
        inv.status = "in_progress"
    _audit(db, actor, inv, "ai_request", kind=kind)
    await db.commit()
    return job
