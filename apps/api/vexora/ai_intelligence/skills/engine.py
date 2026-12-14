"""Skill execution: validated inputs, permission intersection, bounded steps, full record."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.models import Skill, SkillRun
from vexora.ai_intelligence.skills.tools import TOOLS, Context, ToolError, indicator_kind
from vexora.api.errors import PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit

STEP_TIMEOUT = 45.0
RUN_TIMEOUT = 150.0
MAX_STEP_OUTPUT = 40_000  # bytes stored per step


def coerce_inputs(m: mf.Manifest, raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    unknown = set(raw) - set(m.inputs)
    if unknown:
        raise ValidationFailed(f"unknown input(s): {sorted(unknown)}")
    for name, spec in m.inputs.items():
        v = raw.get(name, spec.default)
        if v in (None, ""):
            if spec.required:
                raise ValidationFailed(f"'{spec.label}' is required")
            continue
        if spec.type == "integer":
            try:
                v = int(v)
            except (TypeError, ValueError) as exc:
                raise ValidationFailed(f"'{spec.label}' must be a number") from exc
            if (spec.min is not None and v < spec.min) or (spec.max is not None and v > spec.max):
                raise ValidationFailed(f"'{spec.label}' must be between {spec.min} and {spec.max}")
        else:
            v = str(v).strip()
            if len(v) > 512:
                raise ValidationFailed(f"'{spec.label}' is too long")
            if spec.type == "ip" and indicator_kind(v) != "ip":
                raise ValidationFailed(f"'{spec.label}' must be an IP address")
        out[name] = v
    return out


def _lookup(path: str, scope: dict[str, Any]) -> Any:
    cur: Any = scope
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)] if int(part) < len(cur) else None
        else:
            return None
    return cur


def resolve(value: Any, scope: dict[str, Any]) -> Any:
    """Replace {{ path }} references; a value that is exactly one reference keeps its type."""
    if isinstance(value, str):
        whole = mf.REF_RE.fullmatch(value.strip())
        if whole:
            return _lookup(whole.group(1), scope)
        return mf.REF_RE.sub(lambda m: str(_lookup(m.group(1), scope) or ""), value)
    if isinstance(value, dict):
        return {k: resolve(v, scope) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, scope) for v in value]
    return value


def _condition(
    when: mf.When | None,
    m: mf.Manifest,
    inputs: dict[str, Any],
    steps: dict[str, Any],
    ctx: Context,
) -> str | None:
    """None when the step should run, else the reason it is skipped."""
    if when is None:
        return None
    if when.ai_available is not None and when.ai_available != ctx.ai_available:
        return "no active AI provider" if when.ai_available else "AI provider is active"
    if when.input:
        v = inputs.get(when.input)
        if v in (None, ""):
            return f"input '{when.input}' not provided"
        if when.kind_in and indicator_kind(str(v)) not in when.kind_in:
            return f"'{when.input}' is a {indicator_kind(str(v))}, not {'/'.join(when.kind_in)}"
    if when.step_ok and (steps.get(when.step_ok) or {}).get("_status") != "ok":
        return f"step '{when.step_ok}' did not succeed"
    return None


def _bounded(out: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(out, default=str)
    if len(text) <= MAX_STEP_OUTPUT:
        return json.loads(text)
    return {"_truncated": True, "preview": text[:MAX_STEP_OUTPUT]}


async def run(
    db: AsyncSession,
    skill: Skill,
    raw_inputs: dict[str, Any],
    *,
    auth: Any,
    origin_alert_id: uuid.UUID | None = None,
    allow_ai: bool = True,
    allowed_tools: frozenset[str] | None = None,
    run_timeout: float = RUN_TIMEOUT,
    triggered_by: str = "user",
    orchestration_run_id: uuid.UUID | None = None,
    orchestration_step_seq: int | None = None,
) -> SkillRun:
    """Run an enabled skill for ``auth`` (a user's AuthContext or a system context).

    ``allowed_tools`` (system callers) restricts the tools further: a required step with a
    tool outside it refuses the run, an optional one is skipped.
    """
    from vexora.ai_intelligence.llm.gateway import llm_available

    if not skill.enabled:
        raise ValidationFailed("This skill is disabled.")
    m = mf.Manifest.model_validate(skill.manifest)
    if mf.uses_code(skill.manifest) and skill.source not in mf.CODE_SOURCES:
        raise PermissionDenied("Code steps are allowed only in signed or custom skills.")
    if allowed_tools is not None:
        refused = sorted({s.tool for s in m.steps if not s.optional} - allowed_tools)
        if refused:
            raise PermissionDenied(f"Tools not allowed for this caller: {refused}")
    needed = {TOOLS[s.tool].permission for s in m.steps if s.tool in TOOLS and not s.optional}
    optional = {TOOLS[s.tool].permission for s in m.steps if s.tool in TOOLS and s.optional}
    missing = sorted(needed - set(auth.permissions))
    if missing:
        raise PermissionDenied(f"Running this skill needs permissions you do not hold: {missing}")
    inputs = coerce_inputs(m, raw_inputs)
    user = getattr(auth, "user", None)
    ctx = Context(
        db=db,
        # never more than the skill's tools need, and never more than the caller holds
        permissions=frozenset(needed | (optional & set(auth.permissions))),
        actor=auth.actor,
        user_id=user.id if user is not None else None,
        ai_available=allow_ai and await llm_available(db),
    )
    steps: dict[str, Any] = {}
    record: list[dict[str, Any]] = []
    status, error = "succeeded", None
    t0 = time.monotonic()
    for s in m.steps:
        entry: dict[str, Any] = {"id": s.id, "title": s.title, "tool": s.tool}
        skip = _condition(s.when, m, inputs, steps, ctx)
        if not skip and allowed_tools is not None and s.tool not in allowed_tools:
            skip = f"{s.tool} is not allowed for this caller (optional step)"
        if not skip and TOOLS[s.tool].permission not in ctx.permissions:
            skip = f"you do not hold {TOOLS[s.tool].permission} (optional step)"
        if skip:
            entry |= {"status": "skipped", "reason": skip}
            steps[s.id] = {"_status": "skipped"}
            record.append(entry)
            continue
        remaining = run_timeout - (time.monotonic() - t0)
        if remaining <= 0:
            entry |= {"status": "skipped", "reason": "run time limit reached"}
            record.append(entry)
            status = "partial"
            continue
        tool = TOOLS[s.tool]
        args = resolve(s.with_, {"inputs": inputs, "steps": steps})
        ts = time.monotonic()
        try:
            out = await asyncio.wait_for(
                tool.run(ctx, **args), timeout=min(STEP_TIMEOUT, remaining)
            )
            out = _bounded(out)
            steps[s.id] = {**out, "_status": "ok"}
            entry |= {"status": "ok", "output": out}
        except (ToolError, TimeoutError, ValueError, TypeError) as exc:
            msg = "timed out" if isinstance(exc, TimeoutError) else str(exc)[:300]
            steps[s.id] = {"_status": "failed", "error": msg}
            entry |= {"status": "failed", "error": msg}
            if not s.optional:
                status, error = "failed", f"step '{s.id}' failed: {msg}"
                entry["duration_ms"] = int((time.monotonic() - ts) * 1000)
                record.append(entry)
                break
            status = "partial" if status == "succeeded" else status
        entry["duration_ms"] = int((time.monotonic() - ts) * 1000)
        record.append(entry)
    output = None
    if status != "failed":
        output = {
            k: resolve(v if mf.REF_RE.search(v) else "{{ " + v + " }}", {"steps": steps})
            for k, v in m.output.items()
        }
        output = _bounded({k: _strip(v) for k, v in output.items()})
    run_row = SkillRun(
        id=uuid.uuid4(),
        skill_id=skill.id,
        skill_key=skill.skill_key,
        skill_name=skill.name,
        version=skill.version,
        inputs=inputs,
        status=status,
        steps=record,
        output=output,
        error=error,
        duration_ms=int((time.monotonic() - t0) * 1000),
        origin_alert_id=origin_alert_id,
        user_id=ctx.user_id,
        triggered_by=triggered_by,
        orchestration_run_id=orchestration_run_id,
        orchestration_step_seq=orchestration_step_seq,
    )
    db.add(run_row)
    audit.record(
        db,
        category="skills",
        action="skill.run",
        actor=auth.actor,
        resource_type="skill",
        resource_id=skill.id,
        outcome="success" if status != "failed" else "failure",
        details={
            "skill": skill.skill_key,
            "version": skill.version,
            "status": status,
            "inputs": inputs,
            "ai_invocations": ctx.ai_invocations,
            "triggered_by": triggered_by,
            "orchestration_run_id": str(orchestration_run_id) if orchestration_run_id else None,
            "orchestration_step_seq": orchestration_step_seq,
        },
    )
    await db.commit()
    return run_row


def _strip(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _strip(x) for k, x in v.items() if k != "_status"}
    if isinstance(v, list):
        return [_strip(x) for x in v]
    return v
