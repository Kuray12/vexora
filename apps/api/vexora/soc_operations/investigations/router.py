from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, PermissionDenied, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.identity.models import User
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.soc_operations import sla
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.investigations import service
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationAnalysis,
    InvestigationEntry,
)

router = APIRouter(prefix="/investigations", tags=["investigations"])
DB = Annotated[AsyncSession, Depends(get_db)]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Verdict = Literal["true_positive", "false_positive", "benign", "inconclusive"]


class CreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=service.MAX_ALERTS)
    severity: Severity | None = None


class PatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=3, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    severity: Severity | None = None
    status: Literal["open", "in_progress", "closed"] | None = None
    reason: str | None = Field(default=None, max_length=2000)
    assignee_id: uuid.UUID | None = None
    unassign: bool = False


class AlertIdsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=service.MAX_ALERTS)


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=10000)


class ConcludeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Verdict
    conclusion: str = Field(min_length=10, max_length=10000)
    apply_to_alerts: bool = False


class QuestionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=3, max_length=2000)


class InvestigationOut(BaseModel):
    id: uuid.UUID
    ref: str
    number: int
    title: str
    description: str | None
    status: str
    severity: str
    verdict: str | None
    conclusion: str | None
    origin: str = "manual"
    verdict_source: str | None = None
    ai_assessment: str | None = None
    assignee: dict[str, Any] | None
    created_by: dict[str, Any] | None
    alert_count: int
    created_at: datetime
    updated_at: datetime
    concluded_at: datetime | None
    closed_at: datetime | None
    sla: dict[str, Any] | None = None


async def _users(db: AsyncSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, dict[str, Any]]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    rows = (await db.scalars(select(User).where(User.id.in_(ids)))).all()
    return {u.id: {"id": u.id, "name": u.full_name or u.username, "email": u.email} for u in rows}


async def _out(db: AsyncSession, rows: list[Investigation]) -> list[InvestigationOut]:
    counts = (
        dict(
            (
                await db.execute(
                    select(InvestigationAlert.investigation_id, func.count())
                    .where(InvestigationAlert.investigation_id.in_([r.id for r in rows]))
                    .group_by(InvestigationAlert.investigation_id)
                )
            ).all()
        )
        if rows
        else {}
    )
    users = await _users(db, {r.assignee_id for r in rows} | {r.created_by_id for r in rows})
    verdicts: dict[uuid.UUID, str] = {}
    if rows:
        for iid, assessment in (
            await db.execute(
                select(
                    InvestigationEntry.investigation_id,
                    func.coalesce(
                        InvestigationEntry.data["verdict"].astext,
                        InvestigationEntry.data["assessment"].astext,
                    ),
                )
                .where(
                    InvestigationEntry.investigation_id.in_([r.id for r in rows]),
                    InvestigationEntry.kind == "ai_analysis",
                )
                .order_by(InvestigationEntry.created_at)
            )
        ).all():
            if assessment:
                verdicts[iid] = assessment  # ordered: the latest wins
    at_risk = (await settings_service.load(db)).sla.at_risk_percent
    now = utcnow()
    return [
        InvestigationOut(
            id=r.id,
            ref=service.ref(r),
            number=r.number,
            title=r.title,
            description=r.description,
            status=r.status,
            severity=r.severity,
            verdict=r.verdict,
            origin=r.origin,
            verdict_source=r.verdict_source,
            ai_assessment=verdicts.get(r.id),
            conclusion=r.conclusion,
            assignee=users.get(r.assignee_id) if r.assignee_id else None,
            created_by=users.get(r.created_by_id) if r.created_by_id else None,
            alert_count=int(counts.get(r.id, 0)),
            created_at=r.created_at,
            updated_at=r.updated_at,
            concluded_at=r.concluded_at,
            closed_at=r.closed_at,
            sla=sla.case_sla(r, now, at_risk),
        )
        for r in rows
    ]


async def _get(db: AsyncSession, iid: uuid.UUID) -> Investigation:
    inv = await db.get(Investigation, iid)
    if inv is None:
        raise NotFound("Investigation not found.")
    return inv


def _need_ai(auth: AuthContext) -> None:
    if "ai.execute" not in auth.permissions:
        raise PermissionDenied("Running AI analysis requires the ai.execute permission.")


@router.get("", response_model=Page[InvestigationOut])
async def list_investigations(
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.read")),
    pg: PageParams = Depends(page_params),
    status_: Annotated[list[str] | None, Query(alias="status")] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    mine: bool = False,
    unassigned: bool = False,
    origin: Annotated[list[str] | None, Query()] = None,
    severity: Annotated[list[str] | None, Query()] = None,
    alert_id: uuid.UUID | None = None,
    sla_state: Annotated[Literal["breached", "at_risk"] | None, Query(alias="sla")] = None,
) -> Page[InvestigationOut]:
    stmt = select(Investigation)
    if sla_state:
        at_risk = (await settings_service.load(db)).sla.at_risk_percent
        stmt = stmt.where(
            Investigation.status.in_(("open", "in_progress")),
            sla.case_state_filter(sla_state, utcnow(), at_risk),
        )
    if unassigned:
        stmt = stmt.where(Investigation.assignee_id.is_(None))
    if origin:
        stmt = stmt.where(Investigation.origin.in_(origin))
    if severity:
        stmt = stmt.where(Investigation.severity.in_(severity))
    if status_:
        stmt = stmt.where(Investigation.status.in_(status_))
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        conds = [Investigation.title.ilike(like)]
        digits = q.upper().removeprefix("INV-").lstrip("0")
        if digits.isdigit():
            conds.append(Investigation.number == int(digits))
        stmt = stmt.where(or_(*conds))
    if mine:
        stmt = stmt.where(Investigation.assignee_id == auth.user.id)
    if alert_id:
        stmt = stmt.where(
            Investigation.id.in_(
                select(InvestigationAlert.investigation_id).where(
                    InvestigationAlert.alert_id == alert_id
                )
            )
        )
    total = await audit.count(db, stmt)
    rows = list(
        (
            await db.scalars(
                stmt.order_by(Investigation.updated_at.desc()).offset(pg.offset).limit(pg.page_size)
            )
        ).all()
    )
    return Page(items=await _out(db, rows), total=total, page=pg.page, page_size=pg.page_size)


@router.get("/stats")
async def investigation_stats(
    db: DB, _: AuthContext = Depends(require_permission("investigation.read"))
) -> dict[str, Any]:
    by_status = dict(
        (
            await db.execute(
                select(Investigation.status, func.count()).group_by(Investigation.status)
            )
        ).all()
    )
    by_verdict = dict(
        (
            await db.execute(
                select(Investigation.verdict, func.count())
                .where(Investigation.verdict.is_not(None))
                .group_by(Investigation.verdict)
            )
        ).all()
    )
    active = Investigation.status.in_(("open", "in_progress"))
    queue = (
        await db.execute(
            select(
                func.count().filter(active),
                func.count().filter(active, Investigation.assignee_id.is_(None)),
                func.count().filter(active, Investigation.severity.in_(("critical", "high"))),
                func.count().filter(active, Investigation.origin != "manual"),
                func.count().filter(Investigation.created_at >= utcnow() - timedelta(hours=24)),
            )
        )
    ).one()
    return {
        "by_status": {
            s: int(by_status.get(s, 0)) for s in ("open", "in_progress", "concluded", "closed")
        },
        "by_verdict": {k: int(v) for k, v in by_verdict.items()},
        "queue": {
            "active": int(queue[0]),
            "unassigned": int(queue[1]),
            "high_or_critical": int(queue[2]),
            "automatic": int(queue[3]),
            "opened_24h": int(queue[4]),
        },
        "sla": await _sla_stats(db),
    }


async def _sla_stats(db: AsyncSession) -> dict[str, Any]:
    p = (await settings_service.load(db)).sla
    now = utcnow()
    active = Investigation.status.in_(("open", "in_progress"))
    out: dict[str, Any] = {"enabled": p.enabled}
    for state in ("breached", "at_risk"):
        out[f"open_{state}"] = int(
            await db.scalar(
                select(func.count())
                .select_from(Investigation)
                .where(active, sla.case_state_filter(state, now, p.at_risk_percent))
            )
            or 0
        )
    return out


@router.post("/auto/backfill")
async def backfill_cases(
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
    days: int = Query(7, ge=1, le=30),
) -> dict[str, Any]:
    """Put alerts investigated in the last N days (AI or analyst) into cases."""
    from vexora.soc_operations.investigations import auto_case

    if not await auto_case.enabled(db):
        raise ValidationFailed("Automatic cases are switched off (Auto Triage → Configuration).")
    result = await auto_case.backfill(db, days)
    audit.record(
        db,
        category="investigations",
        action="investigation.backfill",
        actor=auth.actor,
        resource_type="investigation",
        resource_id=None,
        details={"days": days, **result},
    )
    await db.commit()
    return result


@router.post("", response_model=InvestigationOut, status_code=status.HTTP_201_CREATED)
async def create_investigation(
    body: CreateIn, db: DB, auth: AuthContext = Depends(require_permission("investigation.execute"))
) -> InvestigationOut:
    inv = await service.create(
        db,
        auth.actor,
        title=body.title,
        description=body.description,
        alert_ids=body.alert_ids,
        severity=body.severity,
    )
    return (await _out(db, [inv]))[0]


@router.get("/{iid}")
async def get_investigation(
    iid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("investigation.read"))
) -> dict[str, Any]:
    """Case detail. The alert list needs alerts.read and the asset inventory details (owner,
    environment, criticality) need assets.read; without them those parts are withheld and
    ``alerts_restricted`` / ``assets_restricted`` say why. Entities and the risk score are
    part of the case itself and stay visible."""
    can_alerts = "alerts.read" in auth.permissions
    can_assets = "assets.read" in auth.permissions
    inv = await _get(db, iid)
    alerts = (
        await db.scalars(
            select(Alert)
            .join(InvestigationAlert, InvestigationAlert.alert_id == Alert.id)
            .where(InvestigationAlert.investigation_id == inv.id)
            .order_by(Alert.event_time)
        )
    ).all()
    entries = (
        await db.scalars(
            select(InvestigationEntry)
            .where(InvestigationEntry.investigation_id == inv.id)
            .order_by(InvestigationEntry.created_at)
        )
    ).all()
    jobs = (
        await db.scalars(
            select(InvestigationAnalysis)
            .where(InvestigationAnalysis.investigation_id == inv.id)
            .order_by(InvestigationAnalysis.created_at.desc())
            .limit(20)
        )
    ).all()
    users = await _users(db, {e.author_id for e in entries} | {j.requested_by_id for j in jobs})
    entities: dict[tuple[str, str], int] = {}
    for a in alerts:
        for e in a.entities:
            entities[(e["type"], e["value"])] = entities.get((e["type"], e["value"]), 0) + 1
    from vexora.soc_operations.assets import service as asset_service
    from vexora.soc_operations.investigations import risk

    names = {a.asset for a in alerts if a.asset} | {v for (t, v) in entities if t == "host"}
    inventory = await asset_service.match(db, sorted(names)[:200])
    assets_out = {
        a.id: {
            "id": a.id,
            "hostname": a.hostname,
            "criticality": a.criticality if can_assets else None,
            "environment": a.environment if can_assets else None,
            "owner": a.owner if can_assets else None,
        }
        for a in inventory.values()
    }
    latest = next((e for e in reversed(entries) if e.kind == "ai_analysis"), None)
    return {
        **(await _out(db, [inv]))[0].model_dump(),
        "risk": risk.score(
            severity=inv.severity,
            verdict=inv.verdict,
            alerts=list(alerts),
            analysis=(latest.data or {}) if latest else None,
            asset_criticality={
                a.hostname: a.criticality for a in inventory.values() if a.criticality
            },
        ),
        "assets": list(assets_out.values()),
        "asset_names": {k: a.id for k, a in inventory.items()},
        "alerts_restricted": not can_alerts,
        "assets_restricted": not can_assets,
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "event_time": a.event_time,
                "asset": a.asset,
                "rule_id": a.rule_id,
                "source": a.source_vendor,
                "mitre_techniques": a.mitre_techniques,
                "prescore": a.prescore,
                "prescore_reasons": a.prescore_reasons,
            }
            for a in (alerts if can_alerts else [])
        ],
        "entities": [
            {"type": t, "value": v, "alerts": n}
            for (t, v), n in sorted(entities.items(), key=lambda x: -x[1])
        ][:50],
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
        "ai_jobs": [
            {
                "id": j.id,
                "kind": j.kind,
                "status": j.status,
                "question": j.question,
                "created_at": j.created_at,
                "finished_at": j.finished_at,
                "error": j.error,
                "requested_by": users.get(j.requested_by_id) if j.requested_by_id else None,
            }
            for j in jobs
        ],
    }


@router.patch("/{iid}", response_model=InvestigationOut)
async def update_investigation(
    iid: uuid.UUID,
    body: PatchIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> InvestigationOut:
    inv = await _get(db, iid)
    changes = body.model_dump(exclude_none=True, exclude={"unassign"})
    if body.unassign:
        changes["assignee_id"] = None
    if changes.get("assignee_id"):
        u = await db.get(User, changes["assignee_id"])
        if u is None or not u.is_active:
            raise NotFound("Assignee not found or inactive.")
    await service.update_fields(db, auth.actor, inv, changes)
    return (await _out(db, [inv]))[0]


@router.post("/{iid}/alerts")
async def add_alerts(
    iid: uuid.UUID,
    body: AlertIdsIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> dict[str, int]:
    return {"added": await service.add_alerts(db, auth.actor, await _get(db, iid), body.alert_ids)}


@router.delete("/{iid}/alerts/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_alert(
    iid: uuid.UUID,
    alert_id: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> None:
    await service.remove_alert(db, auth.actor, await _get(db, iid), alert_id)


@router.post("/{iid}/notes", status_code=status.HTTP_201_CREATED)
async def add_note(
    iid: uuid.UUID,
    body: NoteIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> dict[str, str]:
    await service.add_note(db, auth.actor, await _get(db, iid), body.body)
    return {"status": "ok"}


@router.post("/{iid}/conclude", response_model=InvestigationOut)
async def conclude(
    iid: uuid.UUID,
    body: ConcludeIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> InvestigationOut:
    inv = await _get(db, iid)
    await service.conclude(
        db,
        auth.actor,
        inv,
        verdict=body.verdict,
        conclusion=body.conclusion.strip(),
        apply_to_alerts=body.apply_to_alerts,
    )
    return (await _out(db, [inv]))[0]


@router.post("/{iid}/analyses", status_code=status.HTTP_202_ACCEPTED)
async def run_analysis(
    iid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("investigation.execute"))
) -> dict[str, Any]:
    _need_ai(auth)
    job = await service.request_ai(db, auth.actor, await _get(db, iid), "analysis")
    return {"id": job.id, "status": job.status}


@router.post("/{iid}/copilot", status_code=status.HTTP_202_ACCEPTED)
async def ask_copilot(
    iid: uuid.UUID,
    body: QuestionIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("investigation.execute")),
) -> dict[str, Any]:
    _need_ai(auth)
    job = await service.request_ai(
        db, auth.actor, await _get(db, iid), "copilot", body.question.strip()
    )
    return {"id": job.id, "status": job.status}
