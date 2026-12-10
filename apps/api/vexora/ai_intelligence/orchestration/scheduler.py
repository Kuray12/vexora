"""Durable scheduler for autonomous operations.

* Schedules are cron expressions evaluated in an IANA timezone.
* Each due slot inserts ``(schedule_id, scheduled_for)`` with a UNIQUE
  constraint, so any number of workers trigger a slot exactly once.
* Missed slots (worker down) are not back-filled: one catch-up run, then the
  next future slot.
* Overlap prevention: if the previous run of the same schedule is still
  active, the slot is recorded as ``skipped_overlap``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import croniter
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import engine
from vexora.ai_intelligence.orchestration.models import (
    TERMINAL_RUN,
    OrchestrationRun,
    ScheduledOperation,
    ScheduledOperationExecution,
)
from vexora.ai_intelligence.orchestration.triggers import Trigger
from vexora.api.context import Actor
from vexora.api.errors import ValidationFailed
from vexora.db.base import utcnow

MIN_INTERVAL = timedelta(minutes=5)
SYSTEM_ACTOR = Actor(user_id=None, label="scheduler")


def validate_schedule(cron: str, tz: str) -> None:
    try:
        zone = ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValidationFailed(f"Unknown timezone '{tz}'.", code="invalid_timezone") from exc
    if not croniter.is_valid(cron):
        raise ValidationFailed(f"Invalid cron expression '{cron}'.", code="invalid_cron")
    it = croniter(cron, datetime.now(zone))
    a, b = it.get_next(datetime), it.get_next(datetime)
    if b - a < MIN_INTERVAL:
        raise ValidationFailed(
            "Schedules may not run more often than every 5 minutes.", code="schedule_too_frequent"
        )


def next_run(cron: str, tz: str, after: datetime) -> datetime:
    zone = ZoneInfo(tz)
    nxt = croniter(cron, after.astimezone(zone)).get_next(datetime)
    return nxt.astimezone(UTC)


async def _previous_run_active(db: AsyncSession, schedule_id: object) -> bool:
    last_run_id = await db.scalar(
        select(ScheduledOperationExecution.run_id)
        .where(
            ScheduledOperationExecution.schedule_id == schedule_id,
            ScheduledOperationExecution.run_id.is_not(None),
        )
        .order_by(ScheduledOperationExecution.scheduled_for.desc())
        .limit(1)
    )
    if last_run_id is None:
        return False
    status = await db.scalar(
        select(OrchestrationRun.status).where(OrchestrationRun.id == last_run_id)
    )
    return status is not None and status not in TERMINAL_RUN


async def trigger_slot(
    db: AsyncSession, sched: ScheduledOperation, slot: datetime, *, manual: bool, actor: Actor
) -> ScheduledOperationExecution | None:
    """Record and trigger one slot. Returns None if another worker already took it."""
    overlap = await _previous_run_active(db, sched.id)
    result = await db.execute(
        insert(ScheduledOperationExecution)
        .values(
            schedule_id=sched.id,
            scheduled_for=slot,
            status="skipped_overlap" if overlap else "triggered",
            reason="previous run of this schedule is still active" if overlap else None,
            manual=manual,
        )
        .on_conflict_do_nothing(constraint="uq_schedule_exec_slot")
        .returning(ScheduledOperationExecution.id)
    )
    exec_id = result.scalar_one_or_none()
    if exec_id is None:
        return None
    execution = await db.get(ScheduledOperationExecution, exec_id)
    assert execution is not None
    sched.last_run_at = utcnow()
    if not overlap:
        trigger = Trigger(
            kind="scheduled_operation",
            operation=sched.operation,  # type: ignore[arg-type]
            source="scheduler",
            title=sched.name,
            source_ref=str(sched.id),
        )
        run, _ = await engine.create_run(
            db,
            trigger,
            trigger_type="schedule",
            actor=actor,
            idempotency_key=f"schedule:{sched.id}:{slot.isoformat()}",
        )
        execution.run_id = run.id
    await db.commit()
    return execution


async def tick(db: AsyncSession, now: datetime | None = None) -> int:
    """Trigger all due schedules. Safe to call concurrently from several workers."""
    now = now or utcnow()
    due = (
        await db.scalars(
            select(ScheduledOperation)
            .where(ScheduledOperation.enabled.is_(True), ScheduledOperation.next_run_at <= now)
            .with_for_update(skip_locked=True)
        )
    ).all()
    fired = 0
    for sched in due:
        slot = sched.next_run_at
        assert slot is not None
        sched.next_run_at = next_run(sched.cron, sched.timezone, now)  # no back-fill
        if await trigger_slot(db, sched, slot, manual=False, actor=SYSTEM_ACTOR):
            fired += 1
    await db.commit()
    return fired
