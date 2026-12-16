from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from vexora.api.errors import AppError, NotFound, PermissionDenied, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.identity.models import User
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.soc_operations import sla
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import graph
from vexora.soc_operations.correlation.models import AlertEntity, Entity
from vexora.soc_operations.incidents import service
from vexora.soc_operations.incidents.models import (
    ESCALATION_LEVELS,
    Incident,
    IncidentEntry,
    IncidentLink,
    IncidentTask,
)
from vexora.soc_operations.investigations.models import Investigation

router = APIRouter(prefix="/incidents", tags=["incidents"])
DB = Annotated[AsyncSession, Depends(get_db)]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Priority = Literal["P1", "P2", "P3", "P4"]
Category = Literal[
    "malware",
    "unauthorized_access",
    "account_compromise",
    "data_exfiltration",
    "denial_of_service",
    "phishing",
    "insider",
    "policy_violation",
    "vulnerability_exploitation",
    "other",
]
Status = Literal["new", "acknowledged", "containment", "eradication", "recovery", "closed"]


class CreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=300)
    summary: str | None = Field(default=None, max_length=10000)
    severity: Severity | None = None
    priority: Priority | None = None
    category: Category = "other"
    investigation_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)


class PatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=3, max_length=300)
    summary: str | None = Field(default=None, max_length=10000)
    severity: Severity | None = None
    priority: Priority | None = None
    category: Category | None = None
    assignee_id: uuid.UUID | None = None
    unassign: bool = False


class StatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Status
    note: str | None = Field(default=None, max_length=5000)
    resolution: Literal["resolved", "false_positive", "duplicate", "accepted_risk"] | None = None
    lessons_learned: str | None = Field(default=None, max_length=10000)


class EscalateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    level: int = Field(ge=1, le=3)
    reason: str = Field(min_length=5, max_length=2000)


class LinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    investigation_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=10000)


class TaskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=300)
    phase: Literal["containment", "eradication", "recovery", "other"] = "containment"
    assignee_id: uuid.UUID | None = None


class TaskPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "done", "cancelled"]


class IncidentOut(BaseModel):
    id: uuid.UUID
    ref: str
    number: int
    title: str
    summary: str | None
    severity: str
    priority: str
    category: str
    status: str
    resolution: str | None
    lessons_learned: str | None
    escalation_level: int
    escalation_label: str
    assignee: dict[str, Any] | None
    created_by: dict[str, Any] | None
    detected_at: datetime
    acknowledged_at: datetime | None
    contained_at: datetime | None
    recovered_at: datetime | None
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    metrics: dict[str, int | None]
    open_tasks: int
    links: dict[str, int]
    sla: dict[str, Any] | None = None


async def _users(db: AsyncSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, dict[str, Any]]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {
        u.id: {"id": u.id, "name": u.full_name or u.username, "email": u.email}
        for u in (await db.scalars(select(User).where(User.id.in_(ids)))).all()
    }


async def _out(db: AsyncSession, rows: list[Incident]) -> list[IncidentOut]:
    ids = [r.id for r in rows]
    tasks = (
        dict(
            (
                await db.execute(
                    select(IncidentTask.incident_id, func.count())
                    .where(IncidentTask.incident_id.in_(ids), IncidentTask.status == "open")
                    .group_by(IncidentTask.incident_id)
                )
            ).all()
        )
        if ids
        else {}
    )
    links: dict[uuid.UUID, dict[str, int]] = {}
    if ids:
        for iid, kind, n in (
            await db.execute(
                select(IncidentLink.incident_id, IncidentLink.kind, func.count())
                .where(IncidentLink.incident_id.in_(ids))
                .group_by(IncidentLink.incident_id, IncidentLink.kind)
            )
        ).all():
            links.setdefault(iid, {})[kind] = int(n)
    users = await _users(db, {r.assignee_id for r in rows} | {r.created_by_id for r in rows})
    at_risk = (await settings_service.load(db)).sla.at_risk_percent
    now = utcnow()
    return [
        IncidentOut(
            id=r.id,
            ref=service.ref(r),
            number=r.number,
            title=r.title,
            summary=r.summary,
            severity=r.severity,
            priority=r.priority,
            category=r.category,
            status=r.status,
            resolution=r.resolution,
            lessons_learned=r.lessons_learned,
            escalation_level=r.escalation_level,
            escalation_label=ESCALATION_LEVELS[r.escalation_level],
            assignee=users.get(r.assignee_id) if r.assignee_id else None,
            created_by=users.get(r.created_by_id) if r.created_by_id else None,
            detected_at=r.detected_at,
            acknowledged_at=r.acknowledged_at,
            contained_at=r.contained_at,
            recovered_at=r.recovered_at,
            closed_at=r.closed_at,
            created_at=r.created_at,
            updated_at=r.updated_at,
            metrics=service.metrics(r),
            open_tasks=int(tasks.get(r.id, 0)),
            links={"investigation": 0, "alert": 0, **links.get(r.id, {})},
            sla=sla.incident_sla(r, now, at_risk),
        )
        for r in rows
    ]


async def _get(db: AsyncSession, iid: uuid.UUID) -> Incident:
    inc = await db.get(Incident, iid)
    if inc is None:
        raise NotFound("Incident not found.")
    return inc


RESPONSE_ATTEMPTS_SHOWN = 20  # per action group on the incident page


@router.get("", response_model=Page[IncidentOut])
async def list_incidents(
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.read")),
    pg: PageParams = Depends(page_params),
    status_: Annotated[list[str] | None, Query(alias="status")] = None,
    priority: Annotated[list[str] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    mine: bool = False,
    investigation_id: uuid.UUID | None = None,
    sla_state: Annotated[Literal["breached", "at_risk"] | None, Query(alias="sla")] = None,
) -> Page[IncidentOut]:
    stmt = select(Incident)
    if sla_state:
        at_risk = (await settings_service.load(db)).sla.at_risk_percent
        stmt = stmt.where(
            Incident.status != "closed",  # the open queue; closed-late ones are in the stats
            sla.incident_state_filter(sla_state, utcnow(), at_risk),
        )
    if status_:
        stmt = stmt.where(
            Incident.status.in_(
                [s for s in status_ if s != "open"]
                + (
                    ["new", "acknowledged", "containment", "eradication", "recovery"]
                    if "open" in status_
                    else []
                )
            )
        )
    if priority:
        stmt = stmt.where(Incident.priority.in_(priority))
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        conds = [Incident.title.ilike(like)]
        digits = q.upper().removeprefix("INC-").lstrip("0")
        if digits.isdigit():
            conds.append(Incident.number == int(digits))
        stmt = stmt.where(or_(*conds))
    if mine:
        stmt = stmt.where(Incident.assignee_id == auth.user.id)
    if investigation_id:
        stmt = stmt.where(
            Incident.id.in_(
                select(IncidentLink.incident_id).where(
                    IncidentLink.kind == "investigation", IncidentLink.ref_id == investigation_id
                )
            )
        )
    total = await audit.count(db, stmt)
    rows = list(
        (
            await db.scalars(
                stmt.order_by(Incident.priority, Incident.updated_at.desc())
                .offset(pg.offset)
                .limit(pg.page_size)
            )
        ).all()
    )
    return Page(items=await _out(db, rows), total=total, page=pg.page, page_size=pg.page_size)


@router.get("/stats")
async def incident_stats(
    db: DB, _: AuthContext = Depends(require_permission("incidents.read"))
) -> dict[str, Any]:
    by_status = dict(
        (await db.execute(select(Incident.status, func.count()).group_by(Incident.status))).all()
    )
    open_by_prio = dict(
        (
            await db.execute(
                select(Incident.priority, func.count())
                .where(Incident.status != "closed")
                .group_by(Incident.priority)
            )
        ).all()
    )
    return {
        "by_status": {k: int(v) for k, v in by_status.items()},
        "open": int(sum(v for k, v in by_status.items() if k != "closed")),
        "open_by_priority": {p: int(open_by_prio.get(p, 0)) for p in ("P1", "P2", "P3", "P4")},
        "sla": await _sla_stats(db),
    }


async def _sla_stats(db: AsyncSession) -> dict[str, Any]:
    p = (await settings_service.load(db)).sla
    now = utcnow()
    open_ = Incident.status != "closed"
    counts = {}
    for state in ("breached", "at_risk"):
        counts[state] = int(
            await db.scalar(
                select(func.count())
                .select_from(Incident)
                .where(open_, sla.incident_state_filter(state, now, p.at_risk_percent))
            )
            or 0
        )
    return {
        "enabled": p.enabled,
        "open_breached": counts["breached"],
        "open_at_risk": counts["at_risk"],
        "compliance": await sla.incident_compliance(db),
    }


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: CreateIn, db: DB, auth: AuthContext = Depends(require_permission("incidents.create"))
) -> IncidentOut:
    if body.investigation_ids and "investigation.read" not in auth.permissions:
        raise PermissionDenied("Linking investigations requires investigation.read.")
    inc = await service.create(
        db,
        auth.actor,
        title=body.title,
        summary=body.summary,
        severity=body.severity,
        priority=body.priority,
        category=body.category,
        investigation_ids=body.investigation_ids,
        alert_ids=body.alert_ids,
    )
    return (await _out(db, [inc]))[0]


@router.get("/{iid}")
async def get_incident(
    iid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("incidents.read"))
) -> dict[str, Any]:
    return await _detail(db, await _get(db, iid), auth)


# Same read gate as the response router (ANY_RESPONSE): response-action records are only
# returned to holders of one of these.
RESPONSE_READ = frozenset({"response.request", "response.approve", "response.execute"})


async def _detail(db: AsyncSession, inc: Incident, auth: AuthContext) -> dict[str, Any]:
    """Incident detail for ``auth``.

    Linked investigations need investigation.read, response actions a response.* permission
    and the alert list alerts.read; without them those sections are empty and the matching
    ``*_restricted`` flag is set, so the UI can say why instead of showing "none".
    """
    can_inv = "investigation.read" in auth.permissions
    can_response = bool(RESPONSE_READ & auth.permissions)
    can_alerts = "alerts.read" in auth.permissions  # alert titles/assets/status (H45)
    alert_ids = await service.alert_ids_of(db, inc.id)
    alerts = (
        (
            await db.scalars(
                select(Alert).where(Alert.id.in_(alert_ids)).order_by(Alert.event_time).limit(500)
            )
        ).all()
        if alert_ids
        else []
    )
    inv_ids = (
        await db.scalars(
            select(IncidentLink.ref_id).where(
                IncidentLink.incident_id == inc.id, IncidentLink.kind == "investigation"
            )
        )
    ).all()
    invs = (
        (await db.scalars(select(Investigation).where(Investigation.id.in_(inv_ids)))).all()
        if inv_ids and can_inv
        else []
    )
    direct = set(
        (
            await db.scalars(
                select(IncidentLink.ref_id).where(
                    IncidentLink.incident_id == inc.id, IncidentLink.kind == "alert"
                )
            )
        ).all()
    )
    tasks = (
        await db.scalars(
            select(IncidentTask)
            .where(IncidentTask.incident_id == inc.id)
            .order_by(IncidentTask.created_at)
        )
    ).all()
    entries = (
        await db.scalars(
            select(IncidentEntry)
            .where(IncidentEntry.incident_id == inc.id)
            .order_by(IncidentEntry.created_at)
        )
    ).all()
    ents = (
        (
            await db.execute(
                select(Entity, func.count())
                .join(AlertEntity, AlertEntity.entity_id == Entity.id)
                .where(AlertEntity.alert_id.in_(alert_ids))
                .group_by(Entity.id)
                .order_by(func.count().desc())
                .limit(50)
            )
        ).all()
        if alert_ids
        else []
    )
    users = await _users(db, {e.author_id for e in entries} | {t.assignee_id for t in tasks})
    mitre = sorted({t for a in alerts for t in a.mitre_techniques})
    from vexora.automation.response.models import ResponseAction
    from vexora.soc_operations.incidents.models import IncidentEvidence

    evidence = (
        await db.scalars(
            select(IncidentEvidence)
            .where(IncidentEvidence.incident_id == inc.id)
            .order_by(IncidentEvidence.created_at)
        )
    ).all()
    # Grouped by what was done (capability, target, connector): the newest attempts of each
    # group plus per-group totals, so a retried action cannot hide the others or grow the page.
    group_cols = (ResponseAction.capability, ResponseAction.target, ResponseAction.connector_name)
    actions: list[ResponseAction] = []
    action_groups: list[dict[str, Any]] = []
    if alert_ids and can_response:
        in_incident = ResponseAction.alert_id.in_(alert_ids)
        rn = (
            func.row_number()
            .over(partition_by=group_cols, order_by=ResponseAction.created_at.desc())
            .label("rn")
        )
        ranked = select(ResponseAction.id, rn).where(in_incident).subquery()
        actions = list(
            (
                await db.scalars(
                    select(ResponseAction)
                    .join(ranked, ranked.c.id == ResponseAction.id)
                    .where(ranked.c.rn <= RESPONSE_ATTEMPTS_SHOWN)
                    .order_by(ResponseAction.created_at.desc())
                )
            ).all()
        )
        for cap, target, conn, st, n in (
            await db.execute(
                select(*group_cols, ResponseAction.status, func.count())
                .where(in_incident)
                .group_by(*group_cols, ResponseAction.status)
            )
        ).all():
            g = next(
                (
                    x
                    for x in action_groups
                    if (x["capability"], x["target"], x["connector"]) == (cap, target, conn)
                ),
                None,
            )
            if g is None:
                g = {"capability": cap, "target": target, "connector": conn, "by_status": {}}
                action_groups.append(g)
            g["by_status"][st] = n
    return {
        **(await _out(db, [inc]))[0].model_dump(),
        "investigations_restricted": not can_inv,
        "response_actions_restricted": not can_response,
        "alerts_restricted": not can_alerts,
        "investigations": [
            {
                "id": i.id,
                "ref": f"INV-{i.number:04d}",
                "title": i.title,
                "status": i.status,
                "verdict": i.verdict,
                "conclusion": i.conclusion,
            }
            for i in invs
        ],
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "event_time": a.event_time,
                "asset": a.asset,
                "rule_id": a.rule_id,
                "direct": a.id in direct,
            }
            for a in (alerts if can_alerts else [])
        ],
        "entities": [
            {"id": e.id, "type": e.type, "value": e.value, "alerts": int(n)} for e, n in ents
        ],
        "mitre_techniques": mitre,
        # source rules' MITRE tactics in order of first appearance (rule-based, not proof)
        "kill_chain": graph.tactic_sequence(list(alerts)),
        "tasks": [
            {
                "id": t.id,
                "title": t.title,
                "phase": t.phase,
                "status": t.status,
                "assignee": users.get(t.assignee_id) if t.assignee_id else None,
                "created_at": t.created_at,
                "done_at": t.done_at,
            }
            for t in tasks
        ],
        "entries": [
            {
                "id": e.id,
                "created_at": e.created_at,
                "kind": e.kind,
                "body": e.body,
                "data": e.data,
                "author": users.get(e.author_id) if e.author_id else None,
            }
            for e in entries
        ],
        "evidence": [
            {
                "id": v.id,
                "filename": v.filename,
                "description": v.description,
                "size": v.size,
                "sha256": v.sha256,
                "content_type": v.content_type,
                "uploaded_by": v.uploaded_by_label,
                "created_at": v.created_at,
            }
            for v in evidence
        ],
        # approval history of response actions taken on this incident's alerts
        "response_actions_total": sum(sum(g["by_status"].values()) for g in action_groups),
        "response_action_groups": action_groups,
        "response_actions": [
            {
                "id": a.id,
                "capability": a.capability,
                "target": a.target,
                "connector": a.connector_name,
                "status": a.status,
                "reason": a.reason,
                "requested_by": a.requested_by_label,
                "created_at": a.created_at,
                "reviewed_by": a.reviewed_by_label,
                "reviewed_at": a.reviewed_at,
                "review_note": a.review_note,
                "executed_by": a.executed_by_label,
                "executed_at": a.executed_at,
                "error": a.error,
                "plan_sha256": a.plan_sha256,
            }
            for a in actions
        ],
    }


async def _check_assignee(db: AsyncSession, auth: AuthContext, user_id: uuid.UUID) -> None:
    if "incidents.assign" not in auth.permissions:
        raise PermissionDenied("Assigning incidents requires incidents.assign.")
    u = await db.get(User, user_id)
    if u is None or not u.is_active:
        raise NotFound("Assignee not found or inactive.")


@router.patch("/{iid}", response_model=IncidentOut)
async def update_incident(
    iid: uuid.UUID,
    body: PatchIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> IncidentOut:
    inc = await _get(db, iid)
    changes = body.model_dump(exclude_none=True, exclude={"unassign"})
    if body.unassign:
        changes["assignee_id"] = None
    if "assignee_id" in changes:
        if "incidents.assign" not in auth.permissions:
            raise PermissionDenied("Assigning incidents requires incidents.assign.")
        if changes["assignee_id"]:
            await _check_assignee(db, auth, changes["assignee_id"])
    await service.update_fields(db, auth.actor, inc, changes)
    return (await _out(db, [inc]))[0]


@router.post("/{iid}/status", response_model=IncidentOut)
async def set_status(
    iid: uuid.UUID,
    body: StatusIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> IncidentOut:
    inc = await _get(db, iid)
    await service.set_status(
        db,
        auth.actor,
        inc,
        body.status,
        note=body.note,
        resolution=body.resolution,
        lessons_learned=body.lessons_learned,
    )
    return (await _out(db, [inc]))[0]


@router.post("/{iid}/escalate", response_model=IncidentOut)
async def escalate(
    iid: uuid.UUID,
    body: EscalateIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.create")),
) -> IncidentOut:
    # Escalation is open to whoever may raise incidents (incl. L1): it only asks for more help.
    inc = await _get(db, iid)
    await service.escalate(db, auth.actor, inc, body.level, body.reason.strip())
    return (await _out(db, [inc]))[0]


@router.post("/{iid}/links")
async def add_links(
    iid: uuid.UUID,
    body: LinkIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> dict[str, int]:
    service.require_investigation_read(auth.actor, body.investigation_ids)
    return {
        "added": await service.link(
            db, auth.actor, await _get(db, iid), body.investigation_ids, body.alert_ids
        )
    }


@router.post("/{iid}/notes", status_code=status.HTTP_201_CREATED)
async def add_note(
    iid: uuid.UUID,
    body: NoteIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> dict[str, str]:
    inc = await _get(db, iid)
    service._open(inc)
    service.entry(db, inc, auth.actor, "note", body.body.strip())
    await db.commit()
    return {"status": "ok"}


@router.post("/{iid}/tasks", status_code=status.HTTP_201_CREATED)
async def add_task(
    iid: uuid.UUID,
    body: TaskIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> dict[str, Any]:
    inc = await _get(db, iid)
    if body.assignee_id:  # same rule as assigning the incident itself (PATCH /incidents/{id})
        await _check_assignee(db, auth, body.assignee_id)
    t = await service.add_task(db, auth.actor, inc, body.title, body.phase, body.assignee_id)
    return {"id": t.id}


@router.patch("/{iid}/tasks/{task_id}")
async def update_task(
    iid: uuid.UUID,
    task_id: uuid.UUID,
    body: TaskPatch,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> dict[str, str]:
    await service.set_task(db, auth.actor, await _get(db, iid), task_id, body.status)
    return {"status": body.status}


def _fmt_secs(s: int | None) -> str:
    if s is None:
        return "—"
    h, rem = divmod(s, 3600)
    return f"{h} h {rem // 60} min" if h else f"{rem // 60} min"


@router.get("/{iid}/handover")
async def handover(
    iid: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.read")),
    fmt: Annotated[Literal["md", "json"], Query(alias="format")] = "md",
) -> Response:
    """Shift / team handover package built from recorded data only."""
    inc = await _get(db, iid)
    d = await _detail(db, inc, auth)
    await audit.record_now(
        category="incidents",
        action="incident.handover_export",
        actor=auth.actor,
        resource_type="incident",
        resource_id=inc.id,
        details={"ref": d["ref"], "format": fmt},
    )
    name = f"{d['ref']}-handover-{utcnow():%Y%m%d-%H%M}"
    if fmt == "json":
        return Response(
            json.dumps({"exported_at": utcnow().isoformat(), **d}, indent=2, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{name}.json"'},
        )
    m = d["metrics"]
    assignee = (d["assignee"] or {}).get("name", "unassigned")
    times = " / ".join(
        _fmt_secs(m[k])
        for k in ("time_to_acknowledge", "time_to_contain", "time_to_recover", "time_to_close")
    )
    lines = [
        f"# {d['ref']}: {d['title']}",
        "",
        f"- **Status:** {d['status']}{' (' + d['resolution'] + ')' if d['resolution'] else ''}",
        f"- **Severity / priority:** {d['severity']} / {d['priority']}"
        f" · **Category:** {d['category']}",
        f"- **Escalation level:** {d['escalation_label']} · **Assignee:** {assignee}",
        f"- **Detected (earliest evidence):** {d['detected_at']:%Y-%m-%d %H:%M UTC}",
        f"- **Time to acknowledge / contain / recover / close:** {times}",
        f"- **Exported:** {utcnow():%Y-%m-%d %H:%M UTC} by {auth.user.email}",
        "",
        "## Summary",
        "",
        d["summary"] or "_No summary recorded._",
        "",
        "## Open response tasks",
        "",
    ]
    open_tasks = [t for t in d["tasks"] if t["status"] == "open"]
    lines += [f"- [ ] ({t['phase']}) {t['title']}" for t in open_tasks] or ["_None._"]
    lines += ["", "## Completed tasks", ""]
    lines += [
        f"- [x] ({t['phase']}) {t['title']} ({t['status']})"
        for t in d["tasks"]
        if t["status"] != "open"
    ] or ["_None._"]
    lines += ["", "## Investigations", ""]
    lines += [
        f"- {i['ref']} {i['title']}: {i['status']}"
        + (f", verdict {i['verdict']}: {i['conclusion']}" if i["verdict"] else "")
        for i in d["investigations"]
    ] or [
        "_Restricted: requires investigation.read._"
        if d["investigations_restricted"]
        else "_None linked._"
    ]
    lines += [
        "",
        f"## Alerts ({len(d['alerts'])})",
        "",
        "| Time (UTC) | Severity | Rule | Title | Asset | Status |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {a['event_time']:%Y-%m-%d %H:%M} | {a['severity']} | {a['rule_id'] or '—'} | "
        f"{a['title'].replace('|', '/')} | {a['asset'] or '—'} | {a['status']} |"
        for a in d["alerts"][:200]
    ]
    lines += ["", "## Affected entities", ""]
    lines += [f"- {e['type']}: `{e['value']}` ({e['alerts']} alerts)" for e in d["entities"]] or [
        "_None._"
    ]
    lines += [
        "",
        "## MITRE ATT&CK (from source rules)",
        "",
        ", ".join(d["mitre_techniques"]) or "_None tagged._",
        "",
        "## Activity log",
        "",
    ]
    lines += [
        f"- {e['created_at']:%Y-%m-%d %H:%M} · "
        f"{(e['author'] or {}).get('name', 'system')} · {e['kind']}"
        + (f": {e['body']}" if e["body"] else "")
        for e in d["entries"]
    ]
    if d["lessons_learned"]:
        lines += ["", "## Lessons learned", "", d["lessons_learned"]]
    return Response(
        "\n".join(lines) + "\n",
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}.md"'},
    )


# --------------------------------------------------------------------------- evidence

SAFE_NAME = __import__("re").compile(r"[^A-Za-z0-9._ ()-]+")
# Whole multipart body: the 50 MB object cap plus room for the boundary, part headers and the
# description field. Kept below the gateway's 55 MB location limit.
EVIDENCE_BODY_MAX = 50 * 1024 * 1024 + 1024 * 1024
DESCRIPTION_MAX = 2000


def _too_large(limit: int) -> AppError:
    return AppError(
        f"Upload larger than {limit // (1024 * 1024)} MB.",
        code="payload_too_large",
        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
    )


def body_cap(limit: int) -> Any:
    """Dependency that rejects a declared Content-Length over ``limit`` without reading the body.

    Declare it before the auth dependency so oversized uploads are refused cheaply.
    """

    async def _dep(request: Request) -> None:
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            raise _too_large(limit)

    return Depends(_dep)


async def read_multipart(request: Request, limit: int, *, max_fields: int) -> FormData:
    """Parse a multipart body (at most one file) under a hard byte cap.

    Called inside the handler, i.e. only after authentication and authorization, so an
    unauthenticated request never makes the API read or spool its body. A body that grows past
    ``limit`` (e.g. chunked with no Content-Length) is cut off with 413.
    """
    ctype = request.headers.get("content-type", "")
    if not ctype.lower().startswith("multipart/form-data"):
        raise ValidationFailed("Expected a multipart/form-data upload with a 'file' field.")

    async def bounded() -> Any:
        seen = 0
        async for chunk in request.stream():
            seen += len(chunk)
            if seen > limit:
                raise _too_large(limit)
            yield chunk

    parser = MultiPartParser(
        request.headers, bounded(), max_files=1, max_fields=max_fields, max_part_size=64 * 1024
    )
    try:
        return await parser.parse()
    except MultiPartException as exc:
        raise ValidationFailed(exc.message) from exc


@router.post("/{iid}/evidence", status_code=status.HTTP_201_CREATED)
async def add_evidence(
    iid: uuid.UUID,
    request: Request,
    db: DB,
    _cap: None = body_cap(EVIDENCE_BODY_MAX),
    auth: AuthContext = Depends(require_permission("incidents.update")),
) -> dict[str, Any]:
    """Attach an evidence file. It is stored immutably with its SHA-256.

    Multipart fields: ``file`` (required) and ``description`` (optional, <= 2000 chars). The body
    is parsed here, after the permission check, never by FastAPI before it.
    """
    inc = await _get(db, iid)
    service._open(inc)  # like notes, tasks and links: a closed incident must be reopened first
    form = await read_multipart(request, EVIDENCE_BODY_MAX, max_fields=1)
    try:
        return await _store_evidence(db, auth, inc, form)
    finally:
        await form.close()


async def _store_evidence(
    db: AsyncSession, auth: AuthContext, inc: Incident, form: FormData
) -> dict[str, Any]:
    from vexora.integrations.storage import service as storage
    from vexora.soc_operations.incidents.models import IncidentEvidence

    file = form.get("file")
    if not isinstance(file, UploadFile):
        raise ValidationFailed("A 'file' field is required.")
    description = form.get("description")
    if description is not None and not isinstance(description, str):
        raise ValidationFailed("'description' must be a text field.")
    if description and len(description) > DESCRIPTION_MAX:
        raise ValidationFailed(f"'description' is longer than {DESCRIPTION_MAX} characters.")
    data = await file.read(storage.MAX_BYTES + 1)
    if not data:
        raise ValidationFailed("The file is empty.")
    obj = await storage.put(
        db,
        auth.actor,
        data,
        purpose="evidence",
        content_type=(file.content_type or "application/octet-stream"),
    )
    name = SAFE_NAME.sub("_", file.filename or "evidence").strip()[:255] or "evidence"
    ev = IncidentEvidence(
        id=uuid.uuid4(),
        incident_id=inc.id,
        object_id=obj.id,
        filename=name,
        description=(description or "").strip() or None,
        size=obj.size,
        sha256=obj.sha256,
        content_type=obj.content_type,
        uploaded_by_id=auth.actor.user_id,
        uploaded_by_label=auth.actor.label,
    )
    db.add(ev)
    service.entry(
        db,
        inc,
        auth.actor,
        "evidence",
        f"Evidence added: {name}",
        evidence_id=str(ev.id),
        sha256=obj.sha256,
        size=obj.size,
    )
    audit.record(
        db,
        category="incidents",
        action="incident.evidence_add",
        actor=auth.actor,
        resource_type="incident",
        resource_id=inc.id,
        details={
            "evidence": str(ev.id),
            "filename": name,
            "sha256": obj.sha256,
            "size": obj.size,
            "backend": obj.backend,
        },
    )
    await db.commit()
    return {
        "id": ev.id,
        "filename": name,
        "sha256": obj.sha256,
        "size": obj.size,
        "backend": obj.backend,
    }


@router.get("/{iid}/evidence/{eid}/download")
async def download_evidence(
    iid: uuid.UUID,
    eid: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("incidents.read")),
) -> Response:
    from vexora.integrations.storage import service as storage
    from vexora.soc_operations.incidents.models import IncidentEvidence

    ev = await db.get(IncidentEvidence, eid)
    if ev is None or ev.incident_id != iid:
        raise NotFound("Evidence not found.")
    _, data = await storage.get(db, ev.object_id)  # verifies the SHA-256
    audit.record(
        db,
        category="incidents",
        action="incident.evidence_download",
        actor=auth.actor,
        resource_type="incident",
        resource_id=iid,
        details={"evidence": str(eid), "filename": ev.filename, "sha256": ev.sha256},
    )
    await db.commit()
    return Response(
        content=data,
        media_type="application/octet-stream",  # never rendered inline
        headers={
            "Content-Disposition": f'attachment; filename="{ev.filename}"',
            "X-Content-SHA256": ev.sha256,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
