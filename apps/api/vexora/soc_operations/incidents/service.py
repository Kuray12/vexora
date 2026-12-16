"""Incident lifecycle, links, tasks, escalation and metrics."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, NotFound, PermissionDenied
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import SEVERITIES, Alert
from vexora.soc_operations.incidents.models import (
    ESCALATION_LEVELS,
    STATUSES,
    Incident,
    IncidentEntry,
    IncidentLink,
    IncidentTask,
)
from vexora.soc_operations.investigations.models import Investigation, InvestigationAlert
from vexora.soc_operations.investigations.service import entry as inv_entry

SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STAGE_AT = {
    "acknowledged": "acknowledged_at",
    "containment": "contained_at",
    "recovery": "recovered_at",
    "closed": "closed_at",
}
# Severity → default priority (analysts may override).
DEFAULT_PRIORITY = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "informational": "P4",
}


def ref(i: Incident) -> str:
    return f"INC-{i.number:04d}"


def entry(
    db: AsyncSession,
    inc: Incident,
    actor: Actor | None,
    kind: str,
    body: str | None = None,
    **data: Any,
) -> None:
    db.add(
        IncidentEntry(
            id=uuid.uuid4(),
            incident_id=inc.id,
            author_id=actor.user_id if actor else None,
            kind=kind,
            body=body,
            data=data,
        )
    )
    inc.updated_at = utcnow()


# Audit-log policy (H40): audit.read is an administration permission (the Administrator role
# has no SOC data access), so incident audit records carry references, enums and the names of
# the fields that changed, never incident free text (title, summary, escalation reason). That
# text stays in the incident itself and its timeline, which require incidents.read.
FREE_TEXT_FIELDS = ("title", "summary")


def _audit(db: AsyncSession, actor: Actor, inc: Incident, action: str, **details: Any) -> None:
    audit.record(
        db,
        category="incidents",
        action=f"incident.{action}",
        actor=actor,
        resource_type="incident",
        resource_id=inc.id,
        details={"ref": ref(inc), **details},
    )


async def alert_ids_of(db: AsyncSession, inc_id: uuid.UUID) -> list[uuid.UUID]:
    """Direct alert links plus alerts of linked investigations."""
    direct = select(IncidentLink.ref_id).where(
        IncidentLink.incident_id == inc_id, IncidentLink.kind == "alert"
    )
    via = select(InvestigationAlert.alert_id).where(
        InvestigationAlert.investigation_id.in_(
            select(IncidentLink.ref_id).where(
                IncidentLink.incident_id == inc_id, IncidentLink.kind == "investigation"
            )
        )
    )
    return list((await db.scalars(direct.union(via))).all())


def require_investigation_read(actor: Actor, inv_ids: list[uuid.UUID]) -> None:
    """Linking an investigation needs investigation.read (system actors are trusted)."""
    if inv_ids and actor.user_id is not None and "investigation.read" not in actor.permissions:
        raise PermissionDenied("Linking investigations requires investigation.read.")


async def _validate_refs(
    db: AsyncSession, inv_ids: list[uuid.UUID], alert_ids: list[uuid.UUID]
) -> tuple[list[Investigation], list[Alert]]:
    invs = (
        list((await db.scalars(select(Investigation).where(Investigation.id.in_(inv_ids)))).all())
        if inv_ids
        else []
    )
    alerts = (
        list((await db.scalars(select(Alert).where(Alert.id.in_(alert_ids)))).all())
        if alert_ids
        else []
    )
    if len(invs) != len(set(inv_ids)) or len(alerts) != len(set(alert_ids)):
        raise NotFound("One or more linked investigations or alerts were not found.")
    return invs, alerts


async def _link(
    db: AsyncSession, actor: Actor, inc: Incident, invs: list[Investigation], alerts: list[Alert]
) -> int:
    rows = [
        {
            "incident_id": inc.id,
            "kind": "investigation",
            "ref_id": i.id,
            "added_by_id": actor.user_id,
        }
        for i in invs
    ]
    rows += [
        {"incident_id": inc.id, "kind": "alert", "ref_id": a.id, "added_by_id": actor.user_id}
        for a in alerts
    ]
    if not rows:
        return 0
    res = await db.execute(
        insert(IncidentLink)
        .values(rows)
        .on_conflict_do_nothing()
        .returning(IncidentLink.kind, IncidentLink.ref_id)
    )
    added = res.all()
    new_invs = {r for k, r in added if k == "investigation"}
    for i in invs:
        if i.id in new_invs:  # trace the link on the investigation as well
            inv_entry(
                db,
                i,
                actor,
                "note",
                f"Linked to incident {ref(inc)}: {inc.title}",
                incident_id=str(inc.id),
            )
    if added:
        entry(db, inc, actor, "linked", None, items=[{"kind": k, "id": str(r)} for k, r in added])
    return len(added)


async def create(
    db: AsyncSession,
    actor: Actor,
    *,
    title: str,
    summary: str | None,
    severity: str | None,
    priority: str | None,
    category: str,
    investigation_ids: list[uuid.UUID],
    alert_ids: list[uuid.UUID],
) -> Incident:
    require_investigation_read(actor, investigation_ids)
    invs, alerts = await _validate_refs(db, investigation_ids, alert_ids)
    inv_alerts = (
        list(
            (
                await db.scalars(
                    select(Alert)
                    .join(InvestigationAlert, InvestigationAlert.alert_id == Alert.id)
                    .where(InvestigationAlert.investigation_id.in_([i.id for i in invs]))
                )
            ).all()
        )
        if invs
        else []
    )
    all_alerts = alerts + inv_alerts
    sev_pool = [a.severity for a in all_alerts] + [i.severity for i in invs]
    severity = severity or min(sev_pool, key=lambda s: SEV_RANK.get(s, 9), default="medium")
    # Detection time = earliest evidence, not the moment someone opened the incident.
    detected = min((a.event_time for a in all_alerts), default=utcnow())
    # A critical asset (asset inventory) raises the default priority one level; a priority
    # chosen by the analyst is kept as is.
    bumped_for: str | None = None
    if priority is None:
        from vexora.soc_operations.assets import service as assets

        hit = await assets.match(db, sorted({a.asset for a in all_alerts if a.asset})[:200])
        crit = next((a for a in hit.values() if a.criticality == "critical"), None)
        if crit is not None and DEFAULT_PRIORITY[severity] != "P1":
            p = DEFAULT_PRIORITY[severity]
            priority = f"P{int(p[1]) - 1}"
            bumped_for = crit.hostname
    inc = Incident(
        id=uuid.uuid4(),
        title=title.strip(),
        summary=(summary or "").strip() or None,
        severity=severity,
        priority=priority or DEFAULT_PRIORITY[severity],
        category=category,
        status="new",
        escalation_level=0,
        assignee_id=None,
        created_by_id=actor.user_id,
        detected_at=detected,
    )
    db.add(inc)
    await db.flush()
    from vexora.soc_operations import sla

    await sla.on_incident_created(db, inc)
    entry(
        db,
        inc,
        actor,
        "created",
        (
            f"Priority raised to {inc.priority} because {bumped_for} is a critical asset."
            if bumped_for
            else None
        ),
        investigations=[str(i.id) for i in invs],
        alerts=[str(a.id) for a in alerts],
        **({"priority_raised_for_critical_asset": bumped_for} if bumped_for else {}),
    )
    await _link(db, actor, inc, invs, alerts)
    _audit(
        db,
        actor,
        inc,
        "create",
        severity=severity,
        priority=inc.priority,
        investigations=len(invs),
        alerts=len(alerts),
    )
    from vexora.integrations.notify import service as notify

    await notify.safe(notify.incident_opened(db, inc))
    await db.commit()
    return inc


async def link(
    db: AsyncSession,
    actor: Actor,
    inc: Incident,
    inv_ids: list[uuid.UUID],
    alert_ids: list[uuid.UUID],
) -> int:
    _open(inc)
    require_investigation_read(actor, inv_ids)
    invs, alerts = await _validate_refs(db, inv_ids, alert_ids)
    n = await _link(db, actor, inc, invs, alerts)
    if n:
        times = [a.event_time for a in alerts]
        if invs:
            times += list(
                (
                    await db.scalars(
                        select(Alert.event_time)
                        .join(InvestigationAlert, InvestigationAlert.alert_id == Alert.id)
                        .where(InvestigationAlert.investigation_id.in_([i.id for i in invs]))
                    )
                ).all()
            )
        if times and min(times) < inc.detected_at:
            inc.detected_at = min(times)
        _audit(db, actor, inc, "link", count=n)
        await db.commit()
    return n


def _open(inc: Incident) -> None:
    if inc.status == "closed":
        raise Conflict("The incident is closed. Reopen it first.", code="incident_closed")


async def set_status(
    db: AsyncSession,
    actor: Actor,
    inc: Incident,
    status: str,
    *,
    note: str | None = None,
    resolution: str | None = None,
    lessons_learned: str | None = None,
) -> None:
    if status == inc.status:
        return
    before = inc.status
    if status == "closed":
        if not resolution:
            raise Conflict("Choose a resolution to close the incident.", code="resolution_required")
        open_tasks = int(
            await db.scalar(
                select(func.count())
                .select_from(IncidentTask)
                .where(IncidentTask.incident_id == inc.id, IncidentTask.status == "open")
            )
            or 0
        )
        if open_tasks and resolution == "resolved":
            raise Conflict(
                f"{open_tasks} response task(s) are still open. Complete or cancel them first.",
                code="open_tasks",
            )
        inc.resolution, inc.lessons_learned = resolution, (lessons_learned or "").strip() or None
    elif before == "closed":
        inc.resolution, inc.closed_at = None, None  # reopened
    elif STATUSES.index(status) < STATUSES.index(before):
        raise Conflict(
            "Incidents move forward through the lifecycle; reopen a closed one instead.",
            code="backward_transition",
        )
    now = utcnow()
    for stage in STATUSES[1 : STATUSES.index(status) + 1]:  # skipped stages count as reached now
        col = STAGE_AT.get(stage)
        if col and getattr(inc, col) is None and not (before == "closed" and stage == "closed"):
            setattr(inc, col, now)
    inc.status = status
    entry(db, inc, actor, "status_change", note, before=before, after=status, resolution=resolution)
    _audit(db, actor, inc, "status", before=before, after=status, resolution=resolution)
    await db.commit()


async def escalate(db: AsyncSession, actor: Actor, inc: Incident, level: int, reason: str) -> None:
    _open(inc)
    if level <= inc.escalation_level:
        raise Conflict("Escalation must raise the level.", code="not_higher")
    before = inc.escalation_level
    inc.escalation_level = level
    entry(
        db,
        inc,
        actor,
        "escalation",
        reason,
        before=ESCALATION_LEVELS[before],
        after=ESCALATION_LEVELS[level],
    )
    _audit(
        db,
        actor,
        inc,
        "escalate",
        before=ESCALATION_LEVELS[before],
        after=ESCALATION_LEVELS[level],
        reason_chars=len(reason),  # the reason itself is on the incident timeline
    )
    await db.commit()


async def update_fields(
    db: AsyncSession, actor: Actor, inc: Incident, changes: dict[str, Any]
) -> None:
    diff = {}
    for k in ("title", "summary", "severity", "priority", "category", "assignee_id"):
        if k in changes and changes[k] != getattr(inc, k):
            diff[k] = {"before": str(getattr(inc, k)), "after": str(changes[k])}
            setattr(inc, k, changes[k])
    if "assignee_id" in diff:
        entry(
            db,
            inc,
            actor,
            "assignment",
            None,
            assignee_id=str(inc.assignee_id) if inc.assignee_id else None,
        )
    text = {k: diff[k] for k in FREE_TEXT_FIELDS if k in diff}
    if text:  # the before/after text is kept on the timeline (incidents.read), not in audit
        entry(db, inc, actor, "edited", None, **text)
    if "priority" in diff:
        from vexora.soc_operations import sla

        await sla.on_priority_changed(db, inc)
    if diff:
        inc.updated_at = utcnow()
        redacted = {k: ({"changed": True} if k in text else v) for k, v in diff.items()}
        _audit(db, actor, inc, "update", changes=redacted)
        await db.commit()


async def add_task(
    db: AsyncSession,
    actor: Actor,
    inc: Incident,
    title: str,
    phase: str,
    assignee_id: uuid.UUID | None,
) -> IncidentTask:
    _open(inc)
    t = IncidentTask(
        id=uuid.uuid4(),
        incident_id=inc.id,
        title=title.strip(),
        phase=phase,
        status="open",
        assignee_id=assignee_id,
        created_by_id=actor.user_id,
    )
    db.add(t)
    entry(db, inc, actor, "task_added", title.strip(), task_id=str(t.id), phase=phase)
    await db.commit()
    return t


async def set_task(
    db: AsyncSession, actor: Actor, inc: Incident, task_id: uuid.UUID, status: str
) -> None:
    _open(inc)
    t = await db.get(IncidentTask, task_id)
    if t is None or t.incident_id != inc.id:
        raise NotFound("Task not found.")
    if t.status == status:
        return
    t.status = status
    t.done_at, t.done_by_id = (utcnow(), actor.user_id) if status != "open" else (None, None)
    entry(db, inc, actor, "task_status", t.title, task_id=str(t.id), status=status)
    await db.commit()


def _secs(a: datetime | None, b: datetime | None) -> int | None:
    return int((b - a).total_seconds()) if a and b else None


def metrics(inc: Incident) -> dict[str, int | None]:
    """Seconds from detection (earliest evidence) to each milestone."""
    return {
        "time_to_acknowledge": _secs(inc.detected_at, inc.acknowledged_at),
        "time_to_contain": _secs(inc.detected_at, inc.contained_at),
        "time_to_recover": _secs(inc.detected_at, inc.recovered_at),
        "time_to_close": _secs(inc.detected_at, inc.closed_at),
    }
