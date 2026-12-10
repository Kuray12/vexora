"""Workflow State Manager + Agent Execution Manager.

State lives entirely in PostgreSQL:

* ``create_run`` classifies, plans and persists a run (idempotent per key).
* ``advance`` moves pending steps to queued/skipped once their dependencies
  are terminal, and finalises the run.
* ``claim_steps`` leases runnable steps with ``FOR UPDATE SKIP LOCKED``, so
  several workers never execute the same step. Expired leases (crashed
  worker) are reclaimed.
* ``execute_step`` runs the agent handler with a timeout and records success,
  BLOCKED, retry or failure.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import agents as agent_mod
from vexora.ai_intelligence.orchestration import reasoning  # noqa: F401  (registers AI agent handlers)
from vexora.ai_intelligence.orchestration.classification import classify
from vexora.ai_intelligence.orchestration.models import (
    TERMINAL_RUN,
    TERMINAL_STEP,
    AgentDefinition,
    OrchestrationEvent,
    OrchestrationRun,
    OrchestrationStep,
)
from vexora.ai_intelligence.orchestration.planner import Plan, evaluate, plan
from vexora.ai_intelligence.orchestration.triggers import Trigger
from vexora.api.context import Actor
from vexora.api.errors import Conflict
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import Alert

log = logging.getLogger("vexora.orchestrator")

LEASE_GRACE = timedelta(seconds=30)
RETRY_BASE_SECONDS = 5
RETRY_CAP_SECONDS = 300


def _event(
    db: AsyncSession,
    run_id: uuid.UUID,
    kind: str,
    message: str,
    step_seq: int | None = None,
    **data: Any,
) -> None:
    db.add(
        OrchestrationEvent(run_id=run_id, step_seq=step_seq, kind=kind, message=message, data=data)
    )


def preview(trigger: Trigger) -> tuple[dict[str, Any], Plan]:
    c = classify(trigger)
    return c.as_dict(), plan(trigger, c)


async def create_run(
    db: AsyncSession,
    trigger: Trigger,
    *,
    trigger_type: str,
    actor: Actor,
    idempotency_key: str | None = None,
) -> tuple[OrchestrationRun, bool]:
    """Persist a new run. Returns (run, created). Duplicate keys return the existing run."""
    if idempotency_key:
        existing = await db.scalar(
            select(OrchestrationRun).where(OrchestrationRun.idempotency_key == idempotency_key)
        )
        if existing:
            return existing, False

    c = classify(trigger)
    p = plan(trigger, c)
    defs = {d.key: d for d in (await db.scalars(select(AgentDefinition))).all()}

    run = OrchestrationRun(
        id=uuid.uuid4(),
        trigger_type=trigger_type,
        trigger=trigger.model_dump(mode="json"),
        idempotency_key=idempotency_key,
        event_class=c.event_class,
        priority=c.priority,
        priority_score=c.score,
        classification=c.as_dict(),
        status="rejected" if p.rejected_reason else "running",
        status_reason=p.rejected_reason,
        escalated=c.escalate,
        escalation_reason=c.escalation_reason,
        created_by_id=actor.user_id,
        summary={},
        steps=[],
    )
    db.add(run)
    await db.flush()  # events reference the run by FK without an ORM relationship
    _event(
        db, run.id, "classified", f"Classified as {c.event_class} ({c.priority})", reasons=c.reasons
    )
    if p.rejected_reason:
        _event(db, run.id, "rejected", p.rejected_reason)
        run.finished_at = utcnow()
    else:
        for s in p.steps:
            d = defs.get(s.agent)
            if d is None:
                raise RuntimeError(f"agent {s.agent} not registered; run `vexora sync-registry`")
            run.steps.append(
                OrchestrationStep(
                    run_id=run.id,
                    seq=s.seq,
                    agent_key=s.agent,
                    task_type=s.task,
                    rationale=s.rationale,
                    depends_on=s.depends_on,
                    conditions=s.conditions,
                    require_success=s.require_success,
                    status="pending",
                    max_attempts=d.max_attempts,
                    timeout_seconds=d.timeout_seconds,
                    input={},
                )
            )
        _event(
            db,
            run.id,
            "planned",
            f"Selected {len({s.agent for s in p.steps})} agent(s) in {len(p.steps)} step(s)",
            steps=[
                {
                    "seq": s.seq,
                    "agent": s.agent,
                    "task": s.task,
                    "why": s.rationale,
                    "depends_on": s.depends_on,
                    "conditions": [cd.get("describe") for cd in s.conditions],
                }
                for s in p.steps
            ],
        )
    if c.escalate:
        _event(db, run.id, "escalated", c.escalation_reason or "escalated")

    audit.record(
        db,
        category="orchestration",
        action="orchestration.run_create",
        actor=actor,
        resource_type="orchestration_run",
        resource_id=run.id,
        details={
            "trigger_type": trigger_type,
            "event_class": c.event_class,
            "priority": c.priority,
            "status": run.status,
        },
    )
    await db.flush()
    if run.status == "running":
        await advance(db, run)
    await db.commit()
    return run, True


async def advance(db: AsyncSession, run: OrchestrationRun) -> None:
    """Queue/skip steps whose dependencies are terminal; finalise the run."""
    await db.refresh(run, attribute_names=["steps", "status"])
    if run.status != "running":
        return
    by_seq = {s.seq: s for s in run.steps}
    changed = True
    while changed:  # skipping a step can unblock its dependents in the same pass
        changed = False
        outputs = {s.seq: s.output for s in run.steps if s.status == "succeeded"}
        for s in run.steps:
            if s.status != "pending":
                continue
            deps = [by_seq[d] for d in s.depends_on]
            if any(d.status not in TERMINAL_STEP for d in deps):
                continue
            bad = [d for d in deps if d.status in {"failed", "blocked", "cancelled"}]
            if bad and s.require_success:
                s.status = "skipped"
                s.status_reason = "dependency not completed: " + ", ".join(
                    f"step {d.seq} {d.status}" for d in bad
                )
                _event(db, run.id, "skipped", s.status_reason, s.seq)
                changed = True
                continue
            if (
                any(d.status == "skipped" for d in deps)
                and s.require_success
                and all(d.status == "skipped" for d in deps)
            ):
                s.status = "skipped"
                s.status_reason = "all dependencies were skipped"
                _event(db, run.id, "skipped", s.status_reason, s.seq)
                changed = True
                continue
            failed_conditions = [
                c
                for c in s.conditions
                if not evaluate(c, trigger=run.trigger, priority=run.priority, outputs=outputs)
            ]
            if failed_conditions:
                s.status = "skipped"
                s.status_reason = "condition not met: " + "; ".join(
                    c.get("describe", c["type"]) for c in failed_conditions
                )
                _event(db, run.id, "skipped", s.status_reason, s.seq)
                changed = True
                continue
            s.status = "queued"
            s.next_attempt_at = utcnow()
            _event(
                db,
                run.id,
                "queued",
                f"{s.agent_key} queued for {s.task_type}",
                s.seq,
                conditions_met=[c.get("describe") for c in s.conditions],
            )
            changed = True

    if all(s.status in TERMINAL_STEP for s in run.steps):
        statuses = {s.status for s in run.steps}
        if "failed" in statuses:
            run.status = "failed"
        elif "blocked" in statuses:
            run.status = "blocked"
        else:
            run.status = "completed"
        blocked = sorted(
            {
                m
                for s in run.steps
                if s.status == "blocked"
                for m in (s.output or {}).get("missing_dependencies", [])
            }
        )
        run.summary = {
            "steps": {st: sum(1 for s in run.steps if s.status == st) for st in sorted(statuses)},
            "missing_dependencies": blocked,
        }
        run.status_reason = (
            "Some agents are blocked by missing dependencies: " + ", ".join(blocked)
            if blocked
            else None
        )
        run.finished_at = utcnow()
        _event(db, run.id, "finished", f"Run {run.status}", summary=run.summary)


# --------------------------------------------------------------------------- #
# Claiming & execution
# --------------------------------------------------------------------------- #


async def claim_steps(
    db: AsyncSession, worker_id: str, limit: int, *, run_id: uuid.UUID | None = None
) -> list[uuid.UUID]:
    if limit <= 0:
        return []
    now = utcnow()
    run_filter = [OrchestrationStep.run_id == run_id] if run_id else []
    rows = (
        await db.scalars(
            select(OrchestrationStep)
            .join(OrchestrationRun, OrchestrationRun.id == OrchestrationStep.run_id)
            .where(
                OrchestrationRun.status == "running",
                *run_filter,
                or_(
                    and_(
                        OrchestrationStep.status == "queued",
                        OrchestrationStep.next_attempt_at <= now,
                    ),
                    and_(
                        OrchestrationStep.status == "running",
                        OrchestrationStep.lease_expires_at < now,
                    ),
                ),
            )
            .order_by(OrchestrationRun.priority, OrchestrationStep.next_attempt_at)
            .limit(limit)
            .with_for_update(of=OrchestrationStep, skip_locked=True)
        )
    ).all()
    claimed: list[uuid.UUID] = []
    for s in rows:
        reclaimed = s.status == "running"
        if reclaimed:
            _event(
                db,
                s.run_id,
                "lease_expired",
                f"Lease of {s.lease_owner} expired; step reclaimed",
                s.seq,
            )
            if s.attempts >= s.max_attempts:
                s.status, s.status_reason = "failed", "worker lost; attempts exhausted"
                s.finished_at, s.lease_owner, s.lease_expires_at = now, None, None
                _event(db, s.run_id, "step_failed", s.status_reason, s.seq)
                continue
        s.status = "running"
        s.attempts += 1
        s.lease_owner = worker_id
        s.lease_expires_at = now + timedelta(seconds=s.timeout_seconds) + LEASE_GRACE
        s.started_at = s.started_at or now
        _event(
            db,
            s.run_id,
            "step_started",
            f"{s.agent_key} started (attempt {s.attempts}/{s.max_attempts})",
            s.seq,
            worker=worker_id,
        )
        claimed.append(s.id)
    await db.commit()
    # Steps failed during reclaim may finish their run.
    for run_id in {s.run_id for s in rows if s.status == "failed"}:
        run = await db.get(OrchestrationRun, run_id)
        if run:
            await advance(db, run)
    await db.commit()
    return claimed


async def execute_step(db: AsyncSession, step_id: uuid.UUID, worker_id: str) -> str:
    step = await db.get(OrchestrationStep, step_id)
    if step is None or step.status != "running" or step.lease_owner != worker_id:
        return "lost_lease"
    run = step.run
    await agent_mod.refresh_dependencies(db)
    definition = await db.get(AgentDefinition, step.agent_key)
    spec = agent_mod.AGENT_INDEX.get(step.agent_key)
    prior_outputs = {
        seq: out
        for seq, out in (
            await db.execute(
                select(OrchestrationStep.seq, OrchestrationStep.output).where(
                    OrchestrationStep.run_id == run.id, OrchestrationStep.status == "succeeded"
                )
            )
        ).all()
    }
    await db.commit()  # release row locks while the agent runs

    outcome: str
    output: dict[str, Any] | None = None
    reason: str | None = None
    retry = False
    started = utcnow()
    ctx: agent_mod.StepContext | None = None
    if definition is None or spec is None or not definition.enabled:
        outcome, reason = "blocked", "agent disabled by administrator"
        output = {"missing_dependencies": [], "blocked_by": "agent_disabled"}
    else:
        sctx = agent_mod.StepContext(
            agent=spec,
            task_type=step.task_type,
            trigger=run.trigger,
            classification=run.classification,
            prior_outputs=prior_outputs,
            run_id=run.id,
            step_seq=step.seq,
        )

        ctx = sctx

        async def run_agent() -> dict[str, Any]:
            from vexora.ai_intelligence.skills import auto as skill_auto

            # Assigned tool skills first, so the agent (and its model) sees their results.
            # Bounded and never raising; part of the step's own timeout.
            sctx.skill_results = await skill_auto.for_step(
                run_id=run.id,
                step_seq=step.seq,
                agent_key=step.agent_key,
                trigger=run.trigger,
                budget=min(skill_auto.PHASE_TIMEOUT, step.timeout_seconds / 2),
            )
            out = await agent_mod.handler_for(step.agent_key)(sctx)
            if sctx.skill_results:
                out["skill_runs"] = skill_auto.summary(sctx.skill_results)
            return out

        try:
            output = await asyncio.wait_for(run_agent(), timeout=step.timeout_seconds)
            outcome = "succeeded"
        except agent_mod.BlockedDependency as exc:
            outcome = "blocked"
            output = {
                "missing_dependencies": exc.missing,
                "details": [
                    {
                        "dependency": m,
                        "label": agent_mod.DEPENDENCIES[m].label,
                        "how_to_enable": agent_mod.DEPENDENCIES[m].how_to_enable,
                    }
                    for m in exc.missing
                ],
            }
            reason = "blocked by missing dependency: " + ", ".join(
                agent_mod.DEPENDENCIES[m].label for m in exc.missing
            )
        except TimeoutError:
            outcome, reason, retry = "failed", f"timed out after {step.timeout_seconds}s", True
        except Exception as exc:  # agent bug or integration error
            log.exception("agent step failed", extra={"step": str(step_id)})
            outcome, reason, retry = "failed", f"{type(exc).__name__}: {exc}"[:500], True

    # Re-load with a lock and verify we still own the lease and the run is live.
    step = (
        await db.scalars(
            select(OrchestrationStep)
            .where(OrchestrationStep.id == step_id)
            .with_for_update(of=OrchestrationStep)
            .execution_options(populate_existing=True)
        )
    ).one()
    await db.refresh(step.run, attribute_names=["status"])
    if step.lease_owner != worker_id or step.status != "running":
        await db.commit()
        return "lost_lease"
    duration_ms = int((utcnow() - started).total_seconds() * 1000)
    if step.run.status == "cancelled":
        step.status, step.status_reason = "cancelled", "run cancelled during execution"
        step.finished_at, step.lease_owner, step.lease_expires_at = utcnow(), None, None
        _event(db, step.run_id, "step_cancelled", "Result discarded: run was cancelled", step.seq)
        await db.commit()
        return "cancelled"

    step.lease_owner, step.lease_expires_at = None, None
    if outcome == "failed" and retry and step.attempts < step.max_attempts:
        delay = min(RETRY_BASE_SECONDS * 2 ** (step.attempts - 1), RETRY_CAP_SECONDS)
        step.status, step.status_reason = "queued", reason
        step.next_attempt_at = utcnow() + timedelta(seconds=delay)
        _event(
            db,
            step.run_id,
            "retry_scheduled",
            f"{reason}; retry in {delay}s",
            step.seq,
            attempt=step.attempts,
            duration_ms=duration_ms,
        )
        await db.commit()
        return "retry"

    step.status, step.status_reason, step.output = outcome, reason, output
    step.finished_at = utcnow()
    if ctx is not None and ctx.skill_results:
        _event(
            db,
            step.run_id,
            "skills_run",
            f"{step.agent_key} ran {len(ctx.skill_results)} assigned skill(s)",
            step.seq,
            skills=[
                {k: r.get(k) for k in ("skill", "status", "run_id", "error")}
                for r in ctx.skill_results
            ],
        )
    kind = {"succeeded": "step_succeeded", "blocked": "step_blocked"}.get(outcome, "step_failed")
    _event(
        db,
        step.run_id,
        kind,
        f"{step.agent_key}: {outcome}" + (f" ({reason})" if reason else ""),
        step.seq,
        duration_ms=duration_ms,
    )
    if outcome == "succeeded" and step.agent_key == "triage_analyst":
        # Alert workflow: a completed triage moves untouched alerts from new to triaged.
        assessment = (output or {}).get("assessment", "done")
        await db.execute(
            update(Alert)
            .where(Alert.orchestration_run_id == step.run_id, Alert.status == "new")
            .values(
                status="triaged",
                status_updated_at=utcnow(),
                status_updated_by_id=None,
                status_reason=f"automatic: triage completed ({assessment})",
            )
        )
    await db.flush()
    run = step.run
    await advance(db, run)
    await db.commit()
    if outcome == "succeeded" and step.agent_key == "triage_analyst":
        from vexora.soc_operations.triage.auto_ticket import maybe_open

        try:
            await maybe_open(db, step.run_id, output or {})
        except Exception:  # never let ticketing break the orchestration
            log.exception("auto-ticket failed", extra={"run": str(step.run_id)})
            await db.rollback()
    if outcome == "succeeded" and step.agent_key in ("triage_analyst", "investigation_analyst"):
        from vexora.soc_operations.investigations.auto_case import from_run

        try:  # case management: investigated alerts always belong to a case
            await from_run(db, step.run_id, step.agent_key, output or {})
        except Exception:
            log.exception("auto-case failed", extra={"run": str(step.run_id)})
            await db.rollback()
    if outcome == "succeeded" and step.agent_key == "triage_analyst":
        from vexora.integrations.notify import service as notify

        await notify.safe(notify.alert_triaged(db, step.run_id, output or {}))
        await db.commit()
    return outcome


# --------------------------------------------------------------------------- #
# Run control
# --------------------------------------------------------------------------- #


async def cancel_run(db: AsyncSession, run: OrchestrationRun, actor: Actor) -> OrchestrationRun:
    if run.status in TERMINAL_RUN:
        raise Conflict(f"Run is already {run.status}.", code="run_terminal")
    run.status, run.status_reason, run.finished_at = (
        "cancelled",
        f"cancelled by {actor.label}",
        utcnow(),
    )
    await db.execute(
        update(OrchestrationStep)
        .where(
            OrchestrationStep.run_id == run.id, OrchestrationStep.status.in_(("pending", "queued"))
        )
        .values(status="cancelled", status_reason="run cancelled", finished_at=utcnow())
    )
    _event(db, run.id, "cancelled", f"Cancelled by {actor.label}")
    audit.record(
        db,
        category="orchestration",
        action="orchestration.run_cancel",
        actor=actor,
        resource_type="orchestration_run",
        resource_id=run.id,
    )
    await db.commit()
    await db.refresh(run)
    return run


async def pause_run(db: AsyncSession, run: OrchestrationRun, actor: Actor) -> OrchestrationRun:
    if run.status != "running":
        raise Conflict("Only running runs can be paused.", code="run_not_running")
    run.status, run.status_reason = "paused", f"paused by {actor.label}"
    _event(db, run.id, "paused", f"Paused by {actor.label}; no new steps will start")
    audit.record(
        db,
        category="orchestration",
        action="orchestration.run_pause",
        actor=actor,
        resource_type="orchestration_run",
        resource_id=run.id,
    )
    await db.commit()
    await db.refresh(run)
    return run


async def resume_run(db: AsyncSession, run: OrchestrationRun, actor: Actor) -> OrchestrationRun:
    if run.status != "paused":
        raise Conflict("Only paused runs can be resumed.", code="run_not_paused")
    run.status, run.status_reason = "running", None
    _event(db, run.id, "resumed", f"Resumed by {actor.label}")
    audit.record(
        db,
        category="orchestration",
        action="orchestration.run_resume",
        actor=actor,
        resource_type="orchestration_run",
        resource_id=run.id,
    )
    await db.flush()
    await advance(db, run)
    await db.commit()
    await db.refresh(run)
    return run
