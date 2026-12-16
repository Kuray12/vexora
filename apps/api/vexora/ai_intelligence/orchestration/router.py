from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import agents as agent_mod
from vexora.ai_intelligence.orchestration import engine, scheduler
from vexora.ai_intelligence.orchestration.models import (
    TERMINAL_RUN,
    AgentDefinition,
    OrchestrationEvent,
    OrchestrationRun,
    OrchestrationStep,
    ScheduledOperation,
    ScheduledOperationExecution,
    WorkerHeartbeat,
)
from vexora.ai_intelligence.orchestration.triggers import ScheduledOperationType, Trigger
from vexora.api.errors import Conflict, NotFound
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(tags=["orchestration"])
DB = Annotated[AsyncSession, Depends(get_db)]
WORKER_ONLINE_WINDOW = timedelta(seconds=45)

# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #


class StepOut(BaseModel):
    seq: int
    agent_key: str
    agent_name: str
    task_type: str
    rationale: str
    depends_on: list[int]
    conditions: list[str]
    require_success: bool
    status: str
    status_reason: str | None
    attempts: int
    max_attempts: int
    timeout_seconds: int
    output: dict[str, Any] | None
    output_redacted: bool = False
    started_at: datetime | None
    finished_at: datetime | None


class EventOut(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    step_seq: int | None
    occurred_at: datetime
    kind: str
    message: str
    data: dict[str, Any]


class RunSummaryOut(BaseModel):
    id: uuid.UUID
    trigger_type: str
    title: str
    source: str
    event_class: str
    priority: str
    priority_score: int
    status: str
    status_reason: str | None
    escalated: bool
    steps_total: int
    steps_done: int
    agents: list[str]
    created_at: datetime
    finished_at: datetime | None
    trigger_redacted: bool = False


class RunDetailOut(RunSummaryOut):
    trigger: dict[str, Any]
    classification: dict[str, Any]
    escalation_reason: str | None
    summary: dict[str, Any]
    steps: list[StepOut]
    events: list[EventOut]


class PreviewStep(BaseModel):
    seq: int
    agent_key: str
    agent_name: str
    task_type: str
    rationale: str
    depends_on: list[int]
    conditions: list[str]
    missing_dependencies: list[str]
    agent_enabled: bool


class PreviewOut(BaseModel):
    classification: dict[str, Any]
    rejected_reason: str | None
    steps: list[PreviewStep]


def _names() -> dict[str, str]:
    return {a.key: a.name for a in agent_mod.AGENTS}


# --------------------------------------------------------------------------- #
# Source-data gating. Runs copy SOC data (alert titles and entities, triage and
# investigation results) out of the modules that own it; ai.read covers only the
# operational view, so the copies stay behind the owning module's permission.
# --------------------------------------------------------------------------- #

# Trigger kind -> permission needed to see the trigger's title, refs and entities.
TRIGGER_PERMISSION: dict[str, str | None] = {
    "security_alert": "alerts.read",
    "assessment_request": "alerts.read",
    "threat_intel": "threat_intel.read",
    "vulnerability": "vulnerabilities.read",
    "detection_quality": "detection.read",
    "scheduled_operation": None,  # operation metadata only
}
# Agent -> permission needed to see its step output (on top of the trigger's).
AGENT_OUTPUT_PERMISSION: dict[str, str] = {
    "triage_analyst": "alerts.read",
    "investigation_analyst": "investigation.read",
    "forensic_analyst": "investigation.read",
    "incident_responder": "incidents.read",
    "threat_hunter": "threat_hunting.execute",
    "malware_analyst": "threat_intel.read",
    "threat_intel_analyst": "threat_intel.read",
    "detection_engineer": "detection.read",
    "vulnerability_analyst": "vulnerabilities.read",
    "reporting_analyst": "reports.read",
}
# Trigger fields that are classification metadata, not source data.
_TRIGGER_META = ("kind", "category", "source_severity", "asset_criticality", "signals", "source")


def _trigger_visible(trigger: dict[str, Any], perms: frozenset[str]) -> bool:
    kind = trigger.get("kind")
    if kind not in TRIGGER_PERMISSION:
        return False  # unknown kind: fail closed
    need = TRIGGER_PERMISSION[kind]
    return need is None or need in perms


def _output_visible(trigger: dict[str, Any], agent_key: str, perms: frozenset[str]) -> bool:
    need = AGENT_OUTPUT_PERMISSION.get(agent_key)
    return need is not None and need in perms and _trigger_visible(trigger, perms)


def _redacted_trigger(trigger: dict[str, Any]) -> dict[str, Any]:
    keep = (
        (*_TRIGGER_META, "operation")
        if trigger.get("kind") == "scheduled_operation"
        else (_TRIGGER_META)
    )
    return {k: trigger[k] for k in keep if k in trigger} | {"redacted": True}


def _event_out(
    e: OrchestrationEvent, trigger: dict[str, Any], agents: dict[int, str], perms: frozenset[str]
) -> EventOut:
    out = EventOut.model_validate(e, from_attributes=True)
    if e.step_seq is None:
        visible = _trigger_visible(trigger, perms)
    else:
        agent = agents.get(e.step_seq)
        visible = agent is not None and _output_visible(trigger, agent, perms)
    if not visible:
        out.data = {"redacted": True} if e.data else {}
    return out


def run_summary(r: OrchestrationRun, perms: frozenset[str] | None = None) -> RunSummaryOut:
    """perms=None: internal caller with full access (e.g. the run's own submitter)."""
    names = _names()
    shown = perms is None or _trigger_visible(r.trigger, perms)
    return RunSummaryOut(
        id=r.id,
        trigger_type=r.trigger_type,
        title=(r.trigger.get("title") if shown else None) or r.event_class,
        trigger_redacted=not shown,
        source=r.trigger.get("source", ""),
        event_class=r.event_class,
        priority=r.priority,
        priority_score=r.priority_score,
        status=r.status,
        status_reason=r.status_reason,
        escalated=r.escalated,
        steps_total=len(r.steps),
        steps_done=sum(
            1
            for s in r.steps
            if s.status in {"succeeded", "failed", "blocked", "skipped", "cancelled"}
        ),
        agents=list(dict.fromkeys(names.get(s.agent_key, s.agent_key) for s in r.steps)),
        created_at=r.created_at,
        finished_at=r.finished_at,
    )


async def run_detail(
    db: AsyncSession, run_id: uuid.UUID, perms: frozenset[str] | None = None
) -> RunDetailOut:
    r = await db.scalar(
        select(OrchestrationRun)
        .where(OrchestrationRun.id == run_id)
        .execution_options(populate_existing=True)
    )
    if r is None:
        raise NotFound("Run not found.")
    steps = (
        await db.scalars(
            select(OrchestrationStep)
            .where(OrchestrationStep.run_id == run_id)
            .order_by(OrchestrationStep.seq)
            .execution_options(populate_existing=True)
        )
    ).all()
    events = (
        await db.scalars(
            select(OrchestrationEvent)
            .where(OrchestrationEvent.run_id == run_id)
            .order_by(OrchestrationEvent.occurred_at, OrchestrationEvent.id)
        )
    ).all()
    names = _names()
    base = run_summary(r, perms)
    agents = {s.seq: s.agent_key for s in steps}

    def show_output(agent_key: str) -> bool:
        return perms is None or _output_visible(r.trigger, agent_key, perms)

    return RunDetailOut(
        **base.model_dump(),
        trigger=r.trigger if not base.trigger_redacted else _redacted_trigger(r.trigger),
        classification=r.classification,
        escalation_reason=r.escalation_reason,
        summary=r.summary,
        steps=[
            StepOut(
                seq=s.seq,
                agent_key=s.agent_key,
                agent_name=names.get(s.agent_key, s.agent_key),
                task_type=s.task_type,
                rationale=s.rationale,
                depends_on=s.depends_on,
                conditions=[c.get("describe", c.get("type", "")) for c in s.conditions],
                require_success=s.require_success,
                status=s.status,
                status_reason=s.status_reason,
                attempts=s.attempts,
                max_attempts=s.max_attempts,
                timeout_seconds=s.timeout_seconds,
                output=s.output if show_output(s.agent_key) else None,
                output_redacted=s.output is not None and not show_output(s.agent_key),
                started_at=s.started_at,
                finished_at=s.finished_at,
            )
            for s in steps
        ],
        events=[
            EventOut.model_validate(e, from_attributes=True)
            if perms is None
            else _event_out(e, r.trigger, agents, perms)
            for e in events
        ],
    )


# --------------------------------------------------------------------------- #
# Orchestrator
# --------------------------------------------------------------------------- #


@router.get("/orchestrator/status")
async def orchestrator_status(
    db: DB, _: AuthContext = Depends(require_permission("ai.read"))
) -> dict[str, Any]:
    await agent_mod.refresh_dependencies(db)
    now = utcnow()
    workers = (
        await db.scalars(
            select(WorkerHeartbeat).order_by(WorkerHeartbeat.last_seen_at.desc()).limit(20)
        )
    ).all()
    step_counts = dict(
        (
            await db.execute(
                select(OrchestrationStep.status, func.count())
                .join(OrchestrationRun, OrchestrationRun.id == OrchestrationStep.run_id)
                .where(OrchestrationRun.status.in_(("running", "paused")))
                .group_by(OrchestrationStep.status)
            )
        ).all()
    )
    run_counts = dict(
        (
            await db.execute(
                select(OrchestrationRun.status, func.count()).group_by(OrchestrationRun.status)
            )
        ).all()
    )
    last24 = dict(
        (
            await db.execute(
                select(OrchestrationRun.status, func.count())
                .where(OrchestrationRun.created_at >= now - timedelta(hours=24))
                .group_by(OrchestrationRun.status)
            )
        ).all()
    )
    escalated_open = await db.scalar(
        select(func.count())
        .select_from(OrchestrationRun)
        .where(
            OrchestrationRun.escalated.is_(True),
            OrchestrationRun.status.not_in(("cancelled", "rejected")),
            OrchestrationRun.created_at >= now - timedelta(days=7),
        )
    )
    schedules = await db.scalar(
        select(func.count())
        .select_from(ScheduledOperation)
        .where(ScheduledOperation.enabled.is_(True))
    )
    online = [w for w in workers if now - w.last_seen_at <= WORKER_ONLINE_WINDOW]
    return {
        "generated_at": now,
        "operational": bool(online),
        "workers": [
            {
                "worker_id": w.worker_id,
                "hostname": w.hostname,
                "version": w.version,
                "concurrency": w.concurrency,
                "active_steps": w.active_steps,
                "started_at": w.started_at,
                "last_seen_at": w.last_seen_at,
                "online": now - w.last_seen_at <= WORKER_ONLINE_WINDOW,
            }
            for w in workers
        ],
        "active_steps": {k: step_counts.get(k, 0) for k in ("pending", "queued", "running")},
        "runs_total": run_counts,
        "runs_last_24h": last24,
        "escalations_last_7d": escalated_open or 0,
        "enabled_schedules": schedules or 0,
        "dependencies": agent_mod.dependency_status(),
    }


@router.post("/orchestrator/preview", response_model=PreviewOut)
async def preview_plan(
    body: Trigger, db: DB, _: AuthContext = Depends(require_permission("ai.read"))
) -> PreviewOut:
    """Dry run: show classification and agent selection without persisting anything."""
    await agent_mod.refresh_dependencies(db)
    classification, p = engine.preview(body)
    defs = {d.key: d for d in (await db.scalars(select(AgentDefinition))).all()}
    names = _names()
    return PreviewOut(
        classification=classification,
        rejected_reason=p.rejected_reason,
        steps=[
            PreviewStep(
                seq=s.seq,
                agent_key=s.agent,
                agent_name=names.get(s.agent, s.agent),
                task_type=s.task,
                rationale=s.rationale,
                depends_on=s.depends_on,
                conditions=[c.get("describe", "") for c in s.conditions],
                missing_dependencies=agent_mod.missing_dependencies(agent_mod.AGENT_INDEX[s.agent]),
                agent_enabled=bool(defs.get(s.agent) and defs[s.agent].enabled),
            )
            for s in p.steps
        ],
    )


@router.post("/orchestrator/runs", response_model=RunDetailOut, status_code=status.HTTP_201_CREATED)
async def submit_run(
    body: Trigger, db: DB, auth: AuthContext = Depends(require_permission("ai.execute"))
) -> RunDetailOut:
    if body.kind == "scheduled_operation":
        raise Conflict(
            "Scheduled operations are triggered by the scheduler.", code="use_schedule_api"
        )
    run, _ = await engine.create_run(db, body, trigger_type="manual", actor=auth.actor)
    return await run_detail(db, run.id)


@router.get("/orchestrator/runs", response_model=Page[RunSummaryOut])
async def list_runs(
    db: DB,
    auth: AuthContext = Depends(require_permission("ai.read")),
    pg: PageParams = Depends(page_params),
    status_: Annotated[str | None, Query(alias="status", max_length=16)] = None,
    active: bool | None = None,
    priority: Annotated[Literal["P1", "P2", "P3", "P4"] | None, Query()] = None,
    trigger_type: Annotated[Literal["manual", "event", "schedule"] | None, Query()] = None,
    escalated: bool | None = None,
) -> Page[RunSummaryOut]:
    stmt = select(OrchestrationRun)
    if status_:
        stmt = stmt.where(OrchestrationRun.status == status_)
    if active is True:
        stmt = stmt.where(OrchestrationRun.status.not_in(TERMINAL_RUN))
    if priority:
        stmt = stmt.where(OrchestrationRun.priority == priority)
    if trigger_type:
        stmt = stmt.where(OrchestrationRun.trigger_type == trigger_type)
    if escalated is not None:
        stmt = stmt.where(OrchestrationRun.escalated.is_(escalated))
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(OrchestrationRun.created_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[run_summary(r, auth.permissions) for r in rows],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/orchestrator/runs/{run_id}", response_model=RunDetailOut)
async def get_run(
    run_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("ai.read"))
) -> RunDetailOut:
    return await run_detail(db, run_id, auth.permissions)


async def _load_run(db: AsyncSession, run_id: uuid.UUID) -> OrchestrationRun:
    run = await db.get(OrchestrationRun, run_id)
    if run is None:
        raise NotFound("Run not found.")
    return run


@router.post("/orchestrator/runs/{run_id}/{action}", response_model=RunDetailOut)
async def control_run(
    run_id: uuid.UUID,
    action: Literal["cancel", "pause", "resume"],
    db: DB,
    auth: AuthContext = Depends(require_permission("orchestrator.manage")),
) -> RunDetailOut:
    run = await _load_run(db, run_id)
    fn = {"cancel": engine.cancel_run, "pause": engine.pause_run, "resume": engine.resume_run}
    await fn[action](db, run, auth.actor)
    return await run_detail(db, run_id, auth.permissions)


@router.get("/orchestrator/decisions", response_model=list[EventOut])
async def recent_decisions(
    db: DB,
    auth: AuthContext = Depends(require_permission("ai.read")),
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> list[EventOut]:
    rows = (
        await db.scalars(
            select(OrchestrationEvent).order_by(OrchestrationEvent.occurred_at.desc()).limit(limit)
        )
    ).all()
    run_ids = {e.run_id for e in rows}
    triggers: dict[uuid.UUID, dict[str, Any]] = {}
    agents: dict[uuid.UUID, dict[int, str]] = {}
    if run_ids:
        for rid, trig in (
            await db.execute(
                select(OrchestrationRun.id, OrchestrationRun.trigger).where(
                    OrchestrationRun.id.in_(run_ids)
                )
            )
        ).all():
            triggers[rid] = trig
        for rid, seq, agent in (
            await db.execute(
                select(
                    OrchestrationStep.run_id, OrchestrationStep.seq, OrchestrationStep.agent_key
                ).where(OrchestrationStep.run_id.in_(run_ids))
            )
        ).all():
            agents.setdefault(rid, {})[seq] = agent
    return [
        _event_out(e, triggers.get(e.run_id, {}), agents.get(e.run_id, {}), auth.permissions)
        for e in rows
    ]


# --------------------------------------------------------------------------- #
# Agents
# --------------------------------------------------------------------------- #


class AgentOut(BaseModel):
    key: str
    name: str
    version: str
    description: str
    spec: dict[str, Any]
    enabled: bool
    timeout_seconds: int
    max_attempts: int
    missing_dependencies: list[dict[str, str]]
    ready: bool
    stats: dict[str, Any]
    updated_at: datetime


class AgentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=5, le=3600)
    max_attempts: int | None = Field(default=None, ge=1, le=5)


async def _agent_stats(db: AsyncSession) -> dict[str, dict[str, Any]]:
    since = utcnow() - timedelta(days=7)
    rows = (
        await db.execute(
            select(OrchestrationStep.agent_key, OrchestrationStep.status, func.count())
            .where(OrchestrationStep.finished_at >= since)
            .group_by(OrchestrationStep.agent_key, OrchestrationStep.status)
        )
    ).all()
    durations = dict(
        (
            await db.execute(
                select(
                    OrchestrationStep.agent_key,
                    func.avg(
                        func.extract(
                            "epoch", OrchestrationStep.finished_at - OrchestrationStep.started_at
                        )
                    ),
                )
                .where(
                    OrchestrationStep.finished_at >= since, OrchestrationStep.status == "succeeded"
                )
                .group_by(OrchestrationStep.agent_key)
            )
        ).all()
    )
    last = dict(
        (
            await db.execute(
                select(
                    OrchestrationStep.agent_key, func.max(OrchestrationStep.finished_at)
                ).group_by(OrchestrationStep.agent_key)
            )
        ).all()
    )
    active = dict(
        (
            await db.execute(
                select(OrchestrationStep.agent_key, func.count())
                .where(OrchestrationStep.status.in_(("queued", "running")))
                .group_by(OrchestrationStep.agent_key)
            )
        ).all()
    )
    out: dict[str, dict[str, Any]] = {}
    for key, st, n in rows:
        out.setdefault(key, {"window_days": 7, "by_status": {}})["by_status"][st] = n
    for a in agent_mod.AGENTS:
        s = out.setdefault(a.key, {"window_days": 7, "by_status": {}})
        done = sum(s["by_status"].values())
        s["executions"] = done
        s["success_rate"] = round(s["by_status"].get("succeeded", 0) / done, 3) if done else None
        avg = durations.get(a.key)
        s["avg_duration_seconds"] = round(float(avg), 2) if avg is not None else None
        s["last_finished_at"] = last.get(a.key)
        s["active_tasks"] = active.get(a.key, 0)
    return out


def agent_out(d: AgentDefinition, stats: dict[str, Any]) -> AgentOut:
    spec = agent_mod.AGENT_INDEX[d.key]
    missing = [
        {
            "key": m,
            "label": agent_mod.DEPENDENCIES[m].label,
            "how_to_enable": agent_mod.DEPENDENCIES[m].how_to_enable,
        }
        for m in agent_mod.missing_dependencies(spec)
    ]
    return AgentOut(
        key=d.key,
        name=d.name,
        version=d.version,
        description=d.description,
        spec={**d.spec, **({"note": spec.extra["note"]} if "note" in spec.extra else {})},
        enabled=d.enabled,
        timeout_seconds=d.timeout_seconds,
        max_attempts=d.max_attempts,
        missing_dependencies=missing,
        ready=d.enabled and not missing,
        stats=stats,
        updated_at=d.updated_at,
    )


@router.get("/agents", response_model=list[AgentOut])
async def list_agents(
    db: DB, _: AuthContext = Depends(require_permission("ai.read"))
) -> list[AgentOut]:
    await agent_mod.refresh_dependencies(db)
    stats = await _agent_stats(db)
    order = {a.key: i for i, a in enumerate(agent_mod.AGENTS)}
    defs = sorted(
        (await db.scalars(select(AgentDefinition))).all(), key=lambda d: order.get(d.key, 99)
    )
    return [agent_out(d, stats.get(d.key, {})) for d in defs if d.key in agent_mod.AGENT_INDEX]


@router.patch("/agents/{key}", response_model=AgentOut)
async def update_agent(
    key: str,
    body: AgentPatch,
    db: DB,
    auth: AuthContext = Depends(require_permission("agents.manage")),
) -> AgentOut:
    d = await db.get(AgentDefinition, key)
    if d is None or key not in agent_mod.AGENT_INDEX:
        raise NotFound("Agent not found.")
    changes: dict[str, Any] = {}
    for f in ("enabled", "timeout_seconds", "max_attempts"):
        v = getattr(body, f)
        if v is not None and v != getattr(d, f):
            changes[f] = {"before": getattr(d, f), "after": v}
            setattr(d, f, v)
    if changes:
        d.updated_by_id, d.updated_at = auth.user.id, utcnow()
        audit.record(
            db,
            category="orchestration",
            action="agent.update",
            actor=auth.actor,
            resource_type="agent",
            resource_id=key,
            details={"changes": changes},
        )
        await db.commit()
    stats = await _agent_stats(db)
    return agent_out(d, stats.get(key, {}))


# --------------------------------------------------------------------------- #
# Scheduled operations
# --------------------------------------------------------------------------- #


class ScheduleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    operation: ScheduledOperationType
    cron: str = Field(min_length=9, max_length=120)
    timezone: str = Field(default="UTC", max_length=64)
    enabled: bool = True


class SchedulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=3, max_length=120)
    cron: str | None = Field(default=None, min_length=9, max_length=120)
    timezone: str | None = Field(default=None, max_length=64)
    enabled: bool | None = None


class ScheduleOut(BaseModel):
    id: uuid.UUID
    name: str
    operation: str
    agent_key: str
    cron: str
    timezone: str
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_status: str | None
    created_at: datetime


class ExecutionOut(BaseModel):
    id: uuid.UUID
    scheduled_for: datetime
    triggered_at: datetime
    status: str
    reason: str | None
    manual: bool
    run_id: uuid.UUID | None
    run_status: str | None


async def schedule_out(db: AsyncSession, s: ScheduledOperation) -> ScheduleOut:
    from vexora.ai_intelligence.orchestration.planner import SCHEDULED_ROUTES

    last = (
        await db.execute(
            select(ScheduledOperationExecution.status, OrchestrationRun.status)
            .outerjoin(OrchestrationRun, OrchestrationRun.id == ScheduledOperationExecution.run_id)
            .where(ScheduledOperationExecution.schedule_id == s.id)
            .order_by(ScheduledOperationExecution.triggered_at.desc())
            .limit(1)
        )
    ).first()
    last_status = None if last is None else (last[1] or last[0])
    return ScheduleOut(
        id=s.id,
        name=s.name,
        operation=s.operation,
        agent_key=SCHEDULED_ROUTES[s.operation][0],
        cron=s.cron,
        timezone=s.timezone,
        enabled=s.enabled,
        next_run_at=s.next_run_at,
        last_run_at=s.last_run_at,
        last_status=last_status,
        created_at=s.created_at,
    )


async def _schedule(db: AsyncSession, sid: uuid.UUID) -> ScheduledOperation:
    s = await db.get(ScheduledOperation, sid)
    if s is None:
        raise NotFound("Schedule not found.")
    return s


async def _name_free(db: AsyncSession, name: str, exclude: uuid.UUID | None = None) -> None:
    stmt = select(ScheduledOperation.id).where(func.lower(ScheduledOperation.name) == name.lower())
    if exclude:
        stmt = stmt.where(ScheduledOperation.id != exclude)
    if await db.scalar(stmt):
        raise Conflict("A schedule with this name already exists.", code="schedule_name_taken")


@router.get("/operations/schedules", response_model=list[ScheduleOut])
async def list_schedules(
    db: DB, _: AuthContext = Depends(require_permission("ai.read"))
) -> list[ScheduleOut]:
    rows = (await db.scalars(select(ScheduledOperation).order_by(ScheduledOperation.name))).all()
    return [await schedule_out(db, s) for s in rows]


@router.post(
    "/operations/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED
)
async def create_schedule(
    body: ScheduleIn, db: DB, auth: AuthContext = Depends(require_permission("operations.manage"))
) -> ScheduleOut:
    scheduler.validate_schedule(body.cron, body.timezone)
    await _name_free(db, body.name)
    s = ScheduledOperation(
        name=body.name.strip(),
        operation=body.operation,
        cron=body.cron.strip(),
        timezone=body.timezone,
        enabled=body.enabled,
        params={},
        next_run_at=scheduler.next_run(body.cron, body.timezone, utcnow())
        if body.enabled
        else None,
        created_by_id=auth.user.id,
    )
    db.add(s)
    await db.flush()
    audit.record(
        db,
        category="operations",
        action="schedule.create",
        actor=auth.actor,
        resource_type="schedule",
        resource_id=s.id,
        details=body.model_dump(),
    )
    await db.commit()
    return await schedule_out(db, s)


@router.patch("/operations/schedules/{sid}", response_model=ScheduleOut)
async def update_schedule(
    sid: uuid.UUID,
    body: SchedulePatch,
    db: DB,
    auth: AuthContext = Depends(require_permission("operations.manage")),
) -> ScheduleOut:
    s = await _schedule(db, sid)
    cron = body.cron if body.cron is not None else s.cron
    tz = body.timezone if body.timezone is not None else s.timezone
    scheduler.validate_schedule(cron, tz)
    if body.name is not None:
        await _name_free(db, body.name, exclude=s.id)
    before = {"name": s.name, "cron": s.cron, "timezone": s.timezone, "enabled": s.enabled}
    if body.name is not None:
        s.name = body.name.strip()
    s.cron, s.timezone = cron.strip(), tz
    if body.enabled is not None:
        s.enabled = body.enabled
    s.next_run_at = scheduler.next_run(s.cron, s.timezone, utcnow()) if s.enabled else None
    after = {"name": s.name, "cron": s.cron, "timezone": s.timezone, "enabled": s.enabled}
    audit.record(
        db,
        category="operations",
        action="schedule.update",
        actor=auth.actor,
        resource_type="schedule",
        resource_id=s.id,
        details={
            "changes": {
                k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]
            }
        },
    )
    await db.commit()
    return await schedule_out(db, s)


@router.delete("/operations/schedules/{sid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    sid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("operations.manage"))
) -> None:
    s = await _schedule(db, sid)
    audit.record(
        db,
        category="operations",
        action="schedule.delete",
        actor=auth.actor,
        resource_type="schedule",
        resource_id=s.id,
        details={"name": s.name, "operation": s.operation, "cron": s.cron},
    )
    await db.delete(s)
    await db.commit()


@router.post(
    "/operations/schedules/{sid}/run",
    response_model=ExecutionOut,
    status_code=status.HTTP_201_CREATED,
)
async def run_schedule_now(
    sid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("operations.manage"))
) -> ExecutionOut:
    s = await _schedule(db, sid)
    audit.record(
        db,
        category="operations",
        action="schedule.run_now",
        actor=auth.actor,
        resource_type="schedule",
        resource_id=s.id,
    )
    ex = await scheduler.trigger_slot(db, s, utcnow(), manual=True, actor=auth.actor)
    if ex is None:
        raise Conflict("This slot was already triggered.", code="duplicate_slot")
    run_status = (
        await db.scalar(select(OrchestrationRun.status).where(OrchestrationRun.id == ex.run_id))
        if ex.run_id
        else None
    )
    return ExecutionOut(
        id=ex.id,
        scheduled_for=ex.scheduled_for,
        triggered_at=ex.triggered_at,
        status=ex.status,
        reason=ex.reason,
        manual=ex.manual,
        run_id=ex.run_id,
        run_status=run_status,
    )


@router.get("/operations/schedules/{sid}/executions", response_model=Page[ExecutionOut])
async def list_executions(
    sid: uuid.UUID,
    db: DB,
    _: AuthContext = Depends(require_permission("ai.read")),
    pg: PageParams = Depends(page_params),
) -> Page[ExecutionOut]:
    await _schedule(db, sid)
    base = select(ScheduledOperationExecution).where(ScheduledOperationExecution.schedule_id == sid)
    total = await audit.count(db, base)
    rows = (
        await db.execute(
            select(ScheduledOperationExecution, OrchestrationRun.status)
            .outerjoin(OrchestrationRun, OrchestrationRun.id == ScheduledOperationExecution.run_id)
            .where(ScheduledOperationExecution.schedule_id == sid)
            .order_by(ScheduledOperationExecution.scheduled_for.desc())
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            ExecutionOut(
                id=e.id,
                scheduled_for=e.scheduled_for,
                triggered_at=e.triggered_at,
                status=e.status,
                reason=e.reason,
                manual=e.manual,
                run_id=e.run_id,
                run_status=rs,
            )
            for e, rs in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )
