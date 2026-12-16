"""Scheduled AI tasks: a prompt for the SOC agents, run on a schedule, results in AI Copilot.

- A task runs **as its owner**: same permissions, same tools, same audit trail as if the
  owner had asked in AI Copilot. If the owner is disabled or loses ``ai.execute``, runs are
  skipped (recorded, never silently).
- Each slot runs at most once (unique task + slot), and a task never overlaps itself.
- The answer is stored as a normal copilot conversation of the owner.
- Optional notification to Telegram and/or a webhook. Their secrets (bot token, webhook URL)
  are stored encrypted. By default only the status and a link are sent; the answer text is
  sent only when the owner explicitly enables it (Telegram is an external service).
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, select
from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import JSONB, UUID, insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from vexora.core.audit import service as audit
from vexora.core.security import crypto, netguard
from vexora.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from vexora.db.session import get_sessionmaker

log = logging.getLogger("vexora.tasks")
PURPOSE = "agent-task-notify"
RUN_TIMEOUT = timedelta(minutes=30)


class AgentTask(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "agent_tasks"
    __table_args__ = (Index("ix_agent_tasks_due", "enabled", "next_run_at"),)

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str | None] = mapped_column(String(16))  # None: auto-route
    schedule_type: Mapped[str] = mapped_column(String(8), nullable=False)  # interval | cron
    interval_minutes: Mapped[int | None] = mapped_column(Integer)
    cron: Mapped[str | None] = mapped_column(String(120))
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    # {"telegram": {"chat_id": str, "token_enc": str}, "webhook": {"url_enc": str},
    #  "include_answer": bool, "only_on": "always" | "failures"}
    notify: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class AgentTaskRun(UUIDPrimaryKey, Base):
    __tablename__ = "agent_task_runs"
    __table_args__ = (
        Index("uq_agent_task_runs_slot", "task_id", "scheduled_for", unique=True),
        Index("ix_agent_task_runs_status", "status", "scheduled_for"),
    )

    task_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False
    )
    scheduled_for: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    manual: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False
    )  # queued|running|completed|failed|skipped
    reason: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    summary: Mapped[str | None] = mapped_column(Text)
    agent: Mapped[str | None] = mapped_column(String(32))
    tools: Mapped[int | None] = mapped_column(Integer)
    notified: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


# --------------------------------------------------------------------------- scheduling


def next_slot(t: AgentTask, after: datetime) -> datetime:
    if t.schedule_type == "interval":
        return after + timedelta(minutes=int(t.interval_minutes or 60))
    from vexora.ai_intelligence.orchestration.scheduler import next_run

    return next_run(t.cron or "0 * * * *", t.timezone, after)


async def enqueue(db: AsyncSession, t: AgentTask, slot: datetime, *, manual: bool) -> bool:
    """Record one slot (queued, or skipped if the task is still running). False if taken."""
    running = await db.scalar(
        select(AgentTaskRun.id).where(
            AgentTaskRun.task_id == t.id,
            AgentTaskRun.status.in_(("queued", "running")),
            AgentTaskRun.scheduled_for > utcnow() - RUN_TIMEOUT,
        )
    )
    res = await db.execute(
        insert(AgentTaskRun)
        .values(
            id=uuid.uuid4(),
            task_id=t.id,
            scheduled_for=slot,
            manual=manual,
            status="skipped" if running else "queued",
            reason="previous run of this task is still running" if running else None,
        )
        .on_conflict_do_nothing(index_elements=["task_id", "scheduled_for"])
        .returning(AgentTaskRun.id)
    )
    if res.scalar_one_or_none() is None:
        return False
    t.last_run_at = utcnow()
    return True


async def tick(db: AsyncSession, now: datetime | None = None) -> int:
    """Queue every due task (safe with several workers)."""
    now = now or utcnow()
    due = (
        await db.scalars(
            select(AgentTask)
            .where(AgentTask.enabled.is_(True), AgentTask.next_run_at <= now)
            .with_for_update(skip_locked=True)
        )
    ).all()
    n = 0
    for t in due:
        slot = t.next_run_at
        assert slot is not None
        t.next_run_at = next_slot(t, now)  # no back-fill after downtime
        n += 1 if await enqueue(db, t, slot, manual=False) else 0
    # runs stuck in "running" (worker died) are failed after the timeout
    await db.execute(
        sql_update(AgentTaskRun)
        .where(AgentTaskRun.status == "running", AgentTaskRun.started_at < now - RUN_TIMEOUT)
        .values(status="failed", reason="worker lost; run timed out", finished_at=now)
    )
    await db.commit()
    return n


async def claim(db: AsyncSession) -> uuid.UUID | None:
    run = await db.scalar(
        select(AgentTaskRun)
        .where(AgentTaskRun.status == "queued")
        .order_by(AgentTaskRun.scheduled_for)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if run is None:
        return None
    run.status, run.started_at = "running", utcnow()
    await db.commit()
    return run.id


# --------------------------------------------------------------------------- execution


async def execute(run_id: uuid.UUID) -> None:
    """Run one claimed task as its owner; store the answer; notify."""
    from vexora.ai_intelligence.copilot import agent
    from vexora.ai_intelligence.copilot.models import CopilotConversation
    from vexora.api.context import Actor
    from vexora.core.identity.models import User
    from vexora.core.rbac.service import effective_permissions

    async with get_sessionmaker()() as db:
        run = await db.get(AgentTaskRun, run_id)
        t = await db.get(AgentTask, run.task_id) if run else None
        if run is None or t is None:
            return
        owner = await db.get(User, t.owner_id)
        perms = await effective_permissions(db, owner.id) if owner else frozenset()
        active = owner is not None and owner.is_active
        if not active or "ai.execute" not in perms:
            run.status, run.finished_at = "skipped", utcnow()
            run.reason = "the task owner is disabled or no longer has the ai.execute permission"
            await db.commit()
            return
        cid = uuid.uuid4()
        db.add(
            CopilotConversation(
                id=cid,
                user_id=owner.id,
                title=f"Scheduled · {t.name} · {run.scheduled_for:%Y-%m-%d %H:%M} UTC"[:120],
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
        run.conversation_id = cid
        await db.commit()
        actor = Actor(user_id=owner.id, label=f"{owner.email} (scheduled task)", permissions=perms)
        task_name, prompt, mode, notify = t.name, t.prompt, t.mode, dict(t.notify or {})
    from vexora.ai_intelligence.llm.attribution import acting_for

    acting_for(owner.id)
    final: dict[str, Any] | None = None
    state = "failed"
    try:
        async for chunk in agent.stream(actor, perms, cid, prompt, mode=mode):
            ev = json.loads(chunk[6:])
            if ev["type"] == "answer":
                final = ev["message"]
            elif ev["type"] == "done":
                state = ev["state"]
    except Exception as exc:  # recorded on the run; the worker keeps going
        log.exception("scheduled task failed")
        final = {"content": f"The task failed: {str(exc)[:300]}", "data": {}}
    data = (final or {}).get("data") or {}
    content = (final or {}).get("content") or "No answer was produced."
    async with get_sessionmaker()() as db:
        run = await db.get(AgentTaskRun, run_id)
        assert run is not None
        run.status = "completed" if state == "completed" else "failed"
        run.finished_at = utcnow()
        run.summary = content[:2000]
        run.agent = (data.get("agent") or {}).get("name")
        run.tools = len(data.get("tools") or [])
        if state != "completed":
            run.reason = "; ".join(data.get("limitations") or []) or "the agent did not finish"
        await db.commit()
    sent = await _notify(notify, task_name, run_id, cid, state, content, data)
    async with get_sessionmaker()() as db:
        run = await db.get(AgentTaskRun, run_id)
        assert run is not None
        run.notified = sent
        audit.record(
            db,
            category="ai",
            action="agent_task.run",
            actor=actor,
            resource_type="agent_task",
            resource_id=run.task_id,
            details={"run": str(run_id), "state": run.status, "notified": sent},
        )
        await db.commit()


def _message(name: str, state: str, content: str, data: dict[str, Any], include: bool) -> str:
    agent = (data.get("agent") or {}).get("name") or "SOC agent"
    head = f"VEXORA scheduled task: {name}\nStatus: {state} · {agent}"
    first = content.strip().splitlines()[0][:300] if content.strip() else ""
    if include:
        return f"{head}\n\n{content[:3500]}"
    return f"{head}\n{first if state != 'completed' else 'Open AI Copilot to read the answer.'}"


async def _notify(
    notify: dict[str, Any],
    name: str,
    run_id: uuid.UUID,
    cid: uuid.UUID,
    state: str,
    content: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    if notify.get("only_on") == "failures" and state == "completed":
        return {"skipped": "only on failures"}
    text = _message(name, state, content, data, bool(notify.get("include_answer")))
    out: dict[str, Any] = {}
    async with httpx.AsyncClient(timeout=15) as http:  # TLS verified (default)
        tg = notify.get("telegram") or {}
        if tg.get("token_enc") and tg.get("chat_id"):
            try:
                token = crypto.decrypt(tg["token_enc"], purpose=PURPOSE)
                r = await http.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": tg["chat_id"], "text": text, "disable_web_page_preview": True},
                )
                out["telegram"] = "sent" if r.status_code == 200 else f"HTTP {r.status_code}"
            except Exception as exc:  # never leak the token in the error
                out["telegram"] = f"failed: {type(exc).__name__}"
        wh = notify.get("webhook") or {}
        if wh.get("url_enc"):
            try:
                url = crypto.decrypt(wh["url_enc"], purpose=PURPOSE)
                await netguard.check_public_https(url)  # re-checked on every send (DNS)
                async with httpx.AsyncClient(
                    timeout=15, transport=netguard.pinned_transport(public=True)
                ) as pinned:  # connects to the vetted address only (no DNS rebinding)
                    r = await pinned.post(
                        url,
                        json={
                            "source": "vexora",
                            "type": "agent_task.run",
                            "task": name,
                            "run_id": str(run_id),
                            "conversation_id": str(cid),
                            "state": state,
                            "agent": (data.get("agent") or {}).get("name"),
                            "text": text,
                        },
                    )
                out["webhook"] = "sent" if r.status_code < 300 else f"HTTP {r.status_code}"
            except netguard.UnsafeDestination:
                out["webhook"] = "blocked: the webhook does not resolve to a public address"
            except Exception as exc:
                out["webhook"] = f"failed: {type(exc).__name__}"
    return out
