"""Scheduled AI tasks API and AI usage (tokens, calls, latency)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.copilot.tasks import (
    PURPOSE,
    AgentTask,
    AgentTaskRun,
    enqueue,
    next_slot,
)
from vexora.api.errors import NotFound, PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.security import crypto, netguard
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(tags=["agent-tasks"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("ai.read")
MANAGE = require_permission("operations.manage")


class NotifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    telegram_chat_id: str | None = Field(default=None, max_length=64)
    telegram_token: str | None = Field(default=None, max_length=200)  # write-only
    webhook_url: HttpUrl | None = None  # write-only
    include_answer: bool = False
    only_on: Literal["always", "failures"] = "always"
    clear_telegram: bool = False
    clear_webhook: bool = False


class TaskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    prompt: str = Field(min_length=10, max_length=4000)
    mode: Literal["triage", "investigate", "respond", "intel", "hunt"] | None = None
    schedule_type: Literal["interval", "cron"]
    interval_minutes: int | None = Field(default=None, ge=15, le=10080)
    cron: str | None = Field(default=None, max_length=120)
    timezone: str = Field(default="UTC", max_length=64)
    enabled: bool = True
    notify: NotifyIn = Field(default_factory=NotifyIn)


def _out(t: AgentTask, last: AgentTaskRun | None = None) -> dict[str, Any]:
    n = t.notify or {}
    return {
        "id": str(t.id),
        "name": t.name,
        "description": t.description,
        "prompt": t.prompt,
        "mode": t.mode,
        "schedule_type": t.schedule_type,
        "interval_minutes": t.interval_minutes,
        "cron": t.cron,
        "timezone": t.timezone,
        "enabled": t.enabled,
        "next_run_at": t.next_run_at,
        "last_run_at": t.last_run_at,
        "owner_id": str(t.owner_id),
        "notify": {  # secrets are never returned
            "telegram": bool((n.get("telegram") or {}).get("token_enc")),
            "telegram_chat_id": (n.get("telegram") or {}).get("chat_id"),
            "webhook": bool((n.get("webhook") or {}).get("url_enc")),
            "include_answer": bool(n.get("include_answer")),
            "only_on": n.get("only_on", "always"),
        },
        "last_run": _run(last) if last else None,
    }


def _run(r: AgentTaskRun) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "scheduled_for": r.scheduled_for,
        "manual": r.manual,
        "status": r.status,
        "reason": r.reason,
        "started_at": r.started_at,
        "finished_at": r.finished_at,
        "conversation_id": str(r.conversation_id) if r.conversation_id else None,
        "summary": r.summary,
        "agent": r.agent,
        "tools": r.tools,
        "notified": r.notified,
    }


def _validate(body: TaskIn) -> None:
    if body.schedule_type == "interval" and not body.interval_minutes:
        raise ValidationFailed("Interval tasks need interval_minutes (15 to 10080).")
    if body.schedule_type == "cron":
        from vexora.ai_intelligence.orchestration.scheduler import validate_schedule

        validate_schedule(body.cron or "", body.timezone)


def _notify(old: dict[str, Any], n: NotifyIn) -> dict[str, Any]:
    out = dict(old or {})
    tg = dict(out.get("telegram") or {})
    if n.clear_telegram:
        tg = {}
    if n.telegram_token:
        tg["token_enc"] = crypto.encrypt(n.telegram_token.strip(), purpose=PURPOSE)
    if n.telegram_chat_id is not None:
        tg["chat_id"] = n.telegram_chat_id.strip()
    out["telegram"] = tg
    wh = dict(out.get("webhook") or {})
    if n.clear_webhook:
        wh = {}
    if n.webhook_url:
        url = str(n.webhook_url)
        try:  # data leaves VEXORA here: public https destinations only
            netguard.literal_check_public_https(url)
        except netguard.UnsafeDestination as exc:
            raise ValidationFailed(f"Webhook: {exc}") from exc
        wh["url_enc"] = crypto.encrypt(url, purpose=PURPOSE)
    out["webhook"] = wh
    out["include_answer"], out["only_on"] = n.include_answer, n.only_on
    return out


async def _get(db: AsyncSession, tid: uuid.UUID) -> AgentTask:
    t = await db.get(AgentTask, tid)
    if t is None:
        raise NotFound("Task not found")
    return t


@router.get("/copilot/tasks")
async def list_tasks(db: DB, auth: AuthContext = Depends(READ)) -> dict[str, Any]:
    tasks = (await db.scalars(select(AgentTask).order_by(AgentTask.created_at))).all()
    last: dict[uuid.UUID, AgentTaskRun] = {}
    for t in tasks:
        r = await db.scalar(
            select(AgentTaskRun)
            .where(AgentTaskRun.task_id == t.id)
            .order_by(AgentTaskRun.scheduled_for.desc())
            .limit(1)
        )
        if r:
            last[t.id] = r
    since = utcnow() - timedelta(days=7)
    by_status = dict(
        (
            await db.execute(
                select(AgentTaskRun.status, func.count())
                .where(AgentTaskRun.scheduled_for >= since)
                .group_by(AgentTaskRun.status)
            )
        ).all()
    )
    return {
        "tasks": [_out(t, last.get(t.id)) for t in tasks],
        "summary": {
            "total": len(tasks),
            "enabled": sum(1 for t in tasks if t.enabled),
            "interval": sum(1 for t in tasks if t.schedule_type == "interval"),
            "cron": sum(1 for t in tasks if t.schedule_type == "cron"),
            "runs_7d": {k: int(v) for k, v in by_status.items()},
        },
    }


@router.post("/copilot/tasks", status_code=status.HTTP_201_CREATED)
async def create_task(body: TaskIn, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    _validate(body)
    assert auth.actor.user_id is not None
    t = AgentTask(
        id=uuid.uuid4(),
        name=body.name.strip(),
        description=body.description,
        prompt=body.prompt.strip(),
        mode=body.mode,
        schedule_type=body.schedule_type,
        interval_minutes=body.interval_minutes if body.schedule_type == "interval" else None,
        cron=body.cron if body.schedule_type == "cron" else None,
        timezone=body.timezone,
        enabled=body.enabled,
        owner_id=auth.actor.user_id,
        notify=_notify({}, body.notify),
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    t.next_run_at = next_slot(t, utcnow()) if t.enabled else None
    db.add(t)
    audit.record(
        db,
        category="operations",
        action="agent_task.create",
        actor=auth.actor,
        resource_type="agent_task",
        resource_id=t.id,
        details={
            "name": t.name,
            "schedule": t.cron or f"every {t.interval_minutes} min",
            "mode": t.mode,
            "notify": _out(t)["notify"],
        },
    )
    await db.commit()
    return _out(t)


@router.put("/copilot/tasks/{tid}")
async def update_task(
    tid: uuid.UUID, body: TaskIn, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    _validate(body)
    t = await _get(db, tid)
    # A task runs with its owner's permissions. Whoever changes it becomes its owner, so a
    # task can never be repointed to run someone else's (higher) permissions for the editor.
    previous_owner = t.owner_id
    if t.owner_id != auth.actor.user_id:
        t.owner_id = auth.actor.user_id
    t.name, t.description, t.prompt, t.mode = (
        body.name.strip(),
        body.description,
        body.prompt,
        body.mode,
    )
    t.schedule_type, t.timezone, t.enabled = body.schedule_type, body.timezone, body.enabled
    t.interval_minutes = body.interval_minutes if body.schedule_type == "interval" else None
    t.cron = body.cron if body.schedule_type == "cron" else None
    t.notify = _notify(t.notify, body.notify)
    t.next_run_at = next_slot(t, utcnow()) if t.enabled else None
    t.updated_at = utcnow()
    audit.record(
        db,
        category="operations",
        action="agent_task.update",
        actor=auth.actor,
        resource_type="agent_task",
        resource_id=t.id,
        details={
            "name": t.name,
            "enabled": t.enabled,
            "notify": _out(t)["notify"],
            **(
                {"owner_changed": {"from": str(previous_owner), "to": str(t.owner_id)}}
                if previous_owner != t.owner_id
                else {}
            ),
        },
    )
    await db.commit()
    return _out(t)


@router.delete("/copilot/tasks/{tid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_task(tid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> None:
    t = await _get(db, tid)
    audit.record(
        db,
        category="operations",
        action="agent_task.delete",
        actor=auth.actor,
        resource_type="agent_task",
        resource_id=t.id,
        details={"name": t.name},
    )
    await db.delete(t)
    await db.commit()


@router.post("/copilot/tasks/{tid}/run", status_code=status.HTTP_202_ACCEPTED)
async def run_now(tid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Queue a run now; the worker picks it up within seconds."""
    t = await _get(db, tid)
    ok = await enqueue(db, t, utcnow(), manual=True)
    audit.record(
        db,
        category="operations",
        action="agent_task.run_now",
        actor=auth.actor,
        resource_type="agent_task",
        resource_id=t.id,
        details={"queued": ok},
    )
    await db.commit()
    return {"queued": ok}


@router.get("/copilot/tasks/{tid}/runs")
async def runs(
    tid: uuid.UUID, db: DB, auth: AuthContext = Depends(READ), limit: int = Query(30, ge=1, le=200)
) -> list[dict[str, Any]]:
    await _get(db, tid)
    rows = (
        await db.scalars(
            select(AgentTaskRun)
            .where(AgentTaskRun.task_id == tid)
            .order_by(AgentTaskRun.scheduled_for.desc())
            .limit(limit)
        )
    ).all()
    return [_run(r) for r in rows]


class NotifyTestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: uuid.UUID | None = None  # test the stored settings of a task
    telegram_chat_id: str | None = Field(default=None, max_length=64)
    telegram_token: str | None = Field(default=None, max_length=200)
    webhook_url: HttpUrl | None = None


@router.post("/copilot/tasks/notify-test")
async def notify_test(
    body: NotifyTestIn, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    """Send a test message (no AI call, no data) to the given or stored channels."""
    stored: dict[str, Any] = {}
    if body.task_id:
        task = await _get(db, body.task_id)
        if task.owner_id != auth.actor.user_id:  # stored tokens are the owner's
            raise PermissionDenied("Only the task owner can test its stored channels.")
        stored = task.notify or {}
    n = _notify(
        stored,
        NotifyIn(
            telegram_chat_id=body.telegram_chat_id,
            telegram_token=body.telegram_token,
            webhook_url=body.webhook_url,
        ),
    )
    from vexora.ai_intelligence.copilot.tasks import _notify as send

    res = await send(
        n | {"include_answer": False, "only_on": "always"},
        "Test message",
        uuid.uuid4(),
        uuid.uuid4(),
        "test",
        "This is a test from VEXORA. No data is included.",
        {},
    )
    audit.record(
        db,
        category="operations",
        action="agent_task.notify_test",
        actor=auth.actor,
        resource_type="agent_task",
        resource_id=body.task_id,
        details=res,
    )
    await db.commit()
    if not res:
        raise ValidationFailed("No notification channel configured.")
    return res


# --------------------------------------------------------------------------- AI usage


@router.get("/ai/usage")
async def usage(
    db: DB,
    auth: AuthContext = Depends(READ),
    days: int | None = Query(None, ge=1, le=90),
    range: Literal["24h", "7d", "30d", "90d"] | None = Query(None),
    mine: bool = False,
) -> dict[str, Any]:
    """Token usage and prompt caching from recorded AI invocations (max 90 days)."""
    from sqlalchemy import case

    from vexora.ai_intelligence.llm.models import AIInvocation as Inv

    hours = {"24h": 24, "7d": 168, "30d": 720, "90d": 2160}[range] if range else (days or 7) * 24
    since = utcnow() - timedelta(hours=hours)
    where = [Inv.created_at >= since]
    if mine:
        where.append(Inv.user_id == auth.user.id)
    tin = func.coalesce(func.sum(Inv.input_tokens), 0)
    tout = func.coalesce(func.sum(Inv.output_tokens), 0)
    tcached = func.coalesce(func.sum(Inv.cached_tokens), 0)
    twrite = func.coalesce(func.sum(Inv.cache_write_tokens), 0)
    hits = func.count().filter(Inv.cached_tokens > 0)
    total = (
        await db.execute(
            select(
                func.count(),
                tin,
                tout,
                func.avg(Inv.latency_ms),
                tcached,
                twrite,
                hits,
                func.count(func.distinct(Inv.model)),
            ).where(*where)
        )
    ).one()
    ok = int(await db.scalar(select(func.count()).where(*where, Inv.status == "succeeded")) or 0)
    bucket = "hour" if hours <= 48 else "day"
    step = func.date_trunc(bucket, Inv.created_at)
    series = (
        await db.execute(
            select(step, func.count(), tin, tout, tcached)
            .where(*where)
            .group_by(step)
            .order_by(step)
        )
    ).all()
    per_task = (
        await db.execute(
            select(Inv.task, func.count(), tin, tout)
            .where(*where)
            .group_by(Inv.task)
            .order_by(func.count().desc())
        )
    ).all()
    per_model = (
        await db.execute(
            select(
                Inv.provider_name,
                Inv.provider_kind,
                Inv.model,
                func.count(),
                tin,
                tout,
                func.avg(Inv.latency_ms),
                tcached,
                twrite,
                hits,
            )
            .where(*where)
            .group_by(Inv.provider_name, Inv.provider_kind, Inv.model)
            .order_by(func.count().desc())
        )
    ).all()
    per_user = []
    if not mine and "ai.manage" in auth.permissions:
        from vexora.core.identity.models import User

        who = case(
            (Inv.user_id.is_(None), "automation"), else_=func.coalesce(User.email, "deleted user")
        )
        per_user = [
            {"user": str(u), "calls": int(c), "tokens": int(i) + int(o)}
            for u, c, i, o in (
                await db.execute(
                    select(who, func.count(), tin, tout)
                    .select_from(Inv)
                    .outerjoin(User, User.id == Inv.user_id)
                    .where(*where)
                    .group_by(who)
                    .order_by((tin + tout).desc())
                    .limit(10)
                )
            ).all()
        ]
    calls, t_in, t_out = int(total[0] or 0), int(total[1]), int(total[2])
    cached, written, hit_calls = int(total[4]), int(total[5]), int(total[6])
    return {
        "days": round(hours / 24, 2),
        "hours": hours,
        "mine": mine,
        "bucket": bucket,
        "calls": calls,
        "succeeded": ok,
        "models": int(total[7] or 0),
        "input_tokens": t_in,
        "output_tokens": t_out,
        "avg_tokens_per_call": round((t_in + t_out) / calls) if calls else None,
        "avg_latency_ms": int(total[3]) if total[3] is not None else None,
        "cache": {
            "read_tokens": cached,
            "write_tokens": written,
            "hit_calls": hit_calls,
            # share of calls that read anything from a prompt cache
            "hit_rate_calls": round(hit_calls / calls, 3) if calls else None,
            # share of all input tokens served from a provider prompt cache
            "hit_rate": round(cached / t_in, 3) if t_in else None,
        },
        "per_day": [
            {
                "date": d.isoformat() if bucket == "hour" else d.date().isoformat(),
                "calls": int(c),
                "input": int(i),
                "output": int(o),
                "cached": int(ca),
            }
            for d, c, i, o, ca in series
        ],
        "per_task": [
            {"task": t, "calls": int(c), "input": int(i), "output": int(o)}
            for t, c, i, o in per_task
        ],
        "per_model": [
            {
                "provider": p,
                "kind": k,
                "strategy": CACHE_STRATEGY.get(k, "none"),
                "model": m,
                "calls": int(c),
                "input": int(i),
                "output": int(o),
                "avg_latency_ms": int(lat) if lat is not None else None,
                "cached": int(ca),
                "cache_write": int(w),
                "hits": int(h),
            }
            for p, k, m, c, i, o, lat, ca, w, h in per_model
        ],
        "per_user": per_user,
    }


# How each provider kind caches prompts (what VEXORA does or relies on).
CACHE_STRATEGY = {
    "anthropic": "explicit: system prompt marked cacheable",
    "openai_compatible": "automatic (provider side)",
    "ollama": "none (local model)",
}
