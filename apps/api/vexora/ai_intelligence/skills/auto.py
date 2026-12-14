"""Declarative skills run by orchestrator agents.

An enabled tool skill (VEXORA, signed or custom; not an instruction/SKILL.md skill) that an
administrator assigned to an agent (**AI Skills -> Guides agents -> Change**) runs when that
agent executes an orchestration step. Its input is filled from an entity of the alert the run
is processing (indicator -> IP/domain/URL/hash, ip -> IP, host -> host, user -> user); the run
outputs are added to the agent's output and, for the AI analysts, to the evidence the model
sees.

The orchestrator is a system actor with a fixed, read-only permission set
(``ORCHESTRATOR_PERMISSIONS``) and tool allowlist (``ORCHESTRATOR_TOOLS``). It never runs SIEM
searches (``siem.*`` need threat_hunting.execute), AI steps (no extra billed calls; the agent's
own model call sees the results) or code steps (sandbox). The skill engine still applies the
permission intersection: required steps outside this set refuse the run, optional ones are
skipped. Limits: ``MAX_PER_STEP`` runs per step, ``MAX_PER_RUN`` per orchestration run,
``PHASE_TIMEOUT`` seconds per step. A failing skill never fails the step: it is recorded.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select

from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.models import Skill, SkillRun
from vexora.api.context import Actor
from vexora.core.audit import service as audit
from vexora.db.session import get_sessionmaker

log = logging.getLogger("vexora.skills.auto")

ORCHESTRATOR_PERMISSIONS = frozenset(
    {
        "skills.execute",
        "threat_intel.read",
        "alerts.read",
        "attack_graph.read",
        "vulnerabilities.read",
    }
)
ORCHESTRATOR_TOOLS = frozenset(
    {"ti.lookup", "ti.ip_reputation", "alerts.search", "entity.profile", "vulns.asset"}
)
TOOL_SKILL_SOURCES = ("bundled", "signed", "custom")
MAX_PER_STEP = 3
MAX_PER_RUN = 6
PHASE_TIMEOUT = 60.0
PROMPT_OUTPUT_CHARS = 6_000  # per skill run, in the agent's evidence
# skill input type -> alert entity types that can fill it
INPUT_ENTITY_TYPES: dict[str, tuple[str, ...]] = {
    "indicator": ("ip", "domain", "url", "file_hash"),
    "ip": ("ip",),
    "host": ("host",),
    "user": ("user",),
}


@dataclass(frozen=True)
class _SystemUser:
    id: None = None


@dataclass(frozen=True)
class SystemAuth:
    """What the skill engine needs from a caller, for the orchestrator (no user)."""

    permissions: frozenset[str] = ORCHESTRATOR_PERMISSIONS
    actor: Actor = field(
        default_factory=lambda: Actor(
            user_id=None, label="orchestrator", permissions=ORCHESTRATOR_PERMISSIONS
        )
    )
    user: _SystemUser | None = None


def bind_inputs(manifest: dict[str, Any], entities: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Inputs for a skill from alert entities, or None if the orchestrator cannot fill it.

    Exactly the required inputs without a default are filled; each must have an entity type
    the input type accepts. The first matching entity (primary alert first) is used.
    """
    m = mf.Manifest.model_validate(manifest)
    inputs: dict[str, Any] = {}
    for name, spec in m.inputs.items():
        if not spec.required or spec.default not in (None, ""):
            continue
        types = INPUT_ENTITY_TYPES.get(spec.type)
        if not types:
            return None
        value = next(
            (e["value"] for e in entities if e.get("type") in types and e.get("value")), None
        )
        if value is None:
            return None
        inputs[name] = str(value)[:512]
    return inputs or None


def _compact(r: SkillRun, reused: bool = False) -> dict[str, Any]:
    import json

    out = json.dumps(r.output, default=str) if r.output is not None else ""
    return {
        "skill": r.skill_key,
        "name": r.skill_name,
        "version": r.version,
        "run_id": str(r.id),
        "status": r.status,
        "inputs": r.inputs,
        "error": r.error,
        "reused": reused,
        "steps": [
            {k: s.get(k) for k in ("id", "status", "reason", "error") if s.get(k) is not None}
            for s in r.steps or []
        ],
        "output": json.loads(out)
        if len(out) <= PROMPT_OUTPUT_CHARS
        else {"_truncated": True, "preview": out[:PROMPT_OUTPUT_CHARS]},
    }


async def _entities(
    db: Any, run_id: uuid.UUID, trigger: dict[str, Any]
) -> tuple[uuid.UUID | None, list[dict[str, Any]]]:
    from vexora.soc_operations.alerts.models import Alert

    alerts = (
        await db.scalars(
            select(Alert)
            .where(Alert.orchestration_run_id == run_id)
            .order_by(Alert.event_time.desc())
            .limit(20)
        )
    ).all()
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for e in [x for a in alerts for x in (a.entities or [])] + list(trigger.get("entities") or []):
        if not isinstance(e, dict):
            continue
        k = (str(e.get("type")), str(e.get("value")))
        if k not in seen:
            seen.add(k)
            out.append({"type": k[0], "value": k[1]})
    return (alerts[0].id if alerts else None), out


async def for_step(
    *,
    run_id: uuid.UUID | None,
    step_seq: int,
    agent_key: str,
    trigger: dict[str, Any],
    budget: float = PHASE_TIMEOUT,
) -> list[dict[str, Any]]:
    """Run the enabled tool skills assigned to ``agent_key``; never raises."""
    if run_id is None:
        return []
    try:
        return await _for_step(run_id, step_seq, agent_key, trigger, budget)
    except Exception:  # skills must never break the orchestration step
        log.exception("orchestrator skill runs failed", extra={"run": str(run_id)})
        return [{"status": "error", "error": "skill runs could not be prepared"}]


async def _for_step(
    run_id: uuid.UUID, step_seq: int, agent_key: str, trigger: dict[str, Any], budget: float
) -> list[dict[str, Any]]:
    from vexora.ai_intelligence.skills import engine

    t0 = time.monotonic()
    async with get_sessionmaker()() as db:
        skills = [
            s
            for s in (
                await db.scalars(
                    select(Skill)
                    .where(Skill.enabled.is_(True), Skill.source.in_(TOOL_SKILL_SOURCES))
                    .order_by(Skill.name)
                )
            ).all()
            if agent_key in (s.agents or [])
        ]
        if not skills:
            return []
        alert_id, entities = await _entities(db, run_id, trigger)
        ids = [(s.id, s.skill_key, s.manifest) for s in skills]
    results: list[dict[str, Any]] = []
    started = 0
    for sid, key, manifest in ids:
        try:
            inputs = bind_inputs(manifest, entities)
            if inputs is not None:  # as the engine stores them (defaults filled)
                inputs = engine.coerce_inputs(mf.Manifest.model_validate(manifest), inputs)
        except Exception as exc:  # invalid manifest or entity value
            results.append({"skill": key, "status": "skipped", "error": str(exc)[:300]})
            continue
        if inputs is None:
            results.append(
                {"skill": key, "status": "skipped", "error": "no alert entity fits its inputs"}
            )
            continue
        async with get_sessionmaker()() as db:
            prior = await db.scalar(
                select(SkillRun)
                .where(
                    SkillRun.orchestration_run_id == run_id,
                    SkillRun.skill_key == key,
                    SkillRun.inputs == inputs,
                )
                .order_by(SkillRun.started_at.desc())
                .limit(1)
            )
            if prior is not None:  # same skill and input earlier in this run (or a retry)
                results.append(_compact(prior, reused=True))
                continue
            if started >= MAX_PER_STEP:
                results.append({"skill": key, "status": "skipped", "error": "step limit reached"})
                continue
            count = await db.scalar(
                select(func.count())
                .select_from(SkillRun)
                .where(SkillRun.orchestration_run_id == run_id)
            )
            if int(count or 0) >= MAX_PER_RUN:
                results.append({"skill": key, "status": "skipped", "error": "run limit reached"})
                continue
            remaining = budget - (time.monotonic() - t0)
            if remaining < 2:
                results.append({"skill": key, "status": "skipped", "error": "time limit reached"})
                continue
            skill = await db.get(Skill, sid)
            if skill is None:
                continue
            started += 1
            try:
                r = await asyncio.wait_for(
                    engine.run(
                        db,
                        skill,
                        inputs,
                        auth=SystemAuth(),
                        origin_alert_id=alert_id,
                        allow_ai=False,
                        allowed_tools=ORCHESTRATOR_TOOLS,
                        run_timeout=remaining,
                        triggered_by="orchestrator",
                        orchestration_run_id=run_id,
                        orchestration_step_seq=step_seq,
                    ),
                    timeout=remaining,
                )
                results.append(_compact(r))
            except Exception as exc:  # refused (permissions/tools), timed out or failed
                await db.rollback()
                msg = "timed out" if isinstance(exc, TimeoutError) else str(exc)[:300]
                results.append({"skill": key, "status": "refused", "error": msg})
                audit.record(
                    db,
                    category="skills",
                    action="skill.run",
                    actor=SystemAuth().actor,
                    resource_type="skill",
                    resource_id=sid,
                    outcome="failure",
                    details={
                        "skill": key,
                        "inputs": inputs,
                        "error": msg,
                        "triggered_by": "orchestrator",
                        "orchestration_run_id": str(run_id),
                        "orchestration_step_seq": step_seq,
                    },
                )
                await db.commit()
    return results


def for_prompt(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The skill results the agent's model sees (runs that produced something)."""
    return [
        {k: r.get(k) for k in ("skill", "name", "status", "inputs", "output", "steps")}
        for r in results
        if r.get("status") in ("succeeded", "partial")
    ]


def summary(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the step output records about the skill runs (without the outputs)."""
    return [{k: v for k, v in r.items() if k != "output"} for r in results]
