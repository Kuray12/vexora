"""Platform-wide AI Copilot: plan → run read-only tools → answer citing the results.

Two structured calls per question, so it works with every provider type (cloud or local):

1. **Plan.** The model sees the question, the recent conversation and the tools the user
   may use, and picks up to MAX_CALLS tool calls.
2. **Answer.** VEXORA runs those tools with the *user's* permissions; each result becomes
   evidence E1…En. The model answers from that evidence only and cites the IDs; unknown
   citations are removed.

The copilot never changes data or takes actions. Values sent to the model are
pseudonymised when the provider is configured to. Without an AI provider the copilot
still answers lookups for indicators in the question, without a narrative.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.copilot import tools as copilot_tools
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.llm.schemas import CopilotAnswer, _Strict
from vexora.ai_intelligence.skills import tools as sk
from vexora.core.audit import service as audit
from vexora.db.base import utcnow

MAX_CALLS = 5
TOOL_TIMEOUT = 40
RESULT_CHARS = 6000
HISTORY = 6

SYSTEM = """You are the VEXORA SOC copilot. You help security analysts understand their \
own platform data: alerts, investigations, incidents, event timelines, threat intelligence \
(IOCs, threat actors), threat hunting, vulnerabilities, integration health and pending \
response approvals. You only analyse and recommend: you cannot change data, run response \
actions or reach the internet. Never invent indicators, counts or findings."""

PLAN_INSTRUCTIONS = """Decide which tools to run to answer the analyst's question. Choose at \
most {n} calls from the tool list in the evidence, using only their names. Put the argument \
in "value" ("" when a tool needs none). Prefer exact values from the question. If the \
question is general knowledge (e.g. explain a technique) or a follow-up answerable from the \
conversation, return no calls. To analyse a given alert, call alert.get first (it already \
includes TI, reputation, detections and related alerts) and add timeline, ti.lookup or \
threat_actor only when they add something. Alert, incident and investigation IDs are UUIDs; \
when the analyst says "this", use the id in current_page."""

ANSWER_INSTRUCTIONS = """Answer the analyst question below from the tool results (E1, E2, …) \
and the conversation. Cite the evidence ids you relied on. If the results do not answer the \
question, say so and say what would. Facts about the analyst's environment must come from \
the results; general security knowledge may be used to explain them and must not be \
presented as an observation. Keep it concise (max ~250 words); use short paragraphs or \
bullet points. Suggest up to 3 follow-up questions."""


class ToolCall(_Strict):
    tool: str
    value: str
    reason: str


class CopilotPlan(_Strict):
    tool_calls: list[ToolCall] = Field(max_length=8)


# --------------------------------------------------------------------------- extra tools


async def _alerts_overview(ctx: sk.Context, hours: Any = 24) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert

    h = sk._int(hours or 24, 1, 720, "hours")
    since = utcnow() - timedelta(hours=h)
    where = Alert.event_time >= since
    sev = dict(
        (
            await ctx.db.execute(
                select(Alert.severity, func.count()).where(where).group_by(Alert.severity)
            )
        ).all()
    )
    status = dict(
        (
            await ctx.db.execute(
                select(Alert.status, func.count()).where(where).group_by(Alert.status)
            )
        ).all()
    )
    top = (
        await ctx.db.execute(
            select(Alert.title, func.count())
            .where(where)
            .group_by(Alert.title)
            .order_by(func.count().desc())
            .limit(8)
        )
    ).all()
    assets = (
        await ctx.db.execute(
            select(Alert.asset, func.count())
            .where(where, Alert.asset.is_not(None))
            .group_by(Alert.asset)
            .order_by(func.count().desc())
            .limit(8)
        )
    ).all()
    return {
        "hours": h,
        "total": sum(sev.values()),
        "by_severity": sev,
        "by_status": status,
        "top_titles": [{"title": t, "count": n} for t, n in top],
        "top_assets": [{"host": a, "count": n} for a, n in assets],
    }


async def _incidents_open(ctx: sk.Context) -> dict[str, Any]:
    from vexora.soc_operations.incidents.models import Incident

    rows = (
        await ctx.db.scalars(
            select(Incident)
            .where(Incident.status != "closed")
            .order_by(Incident.created_at.desc())
            .limit(20)
        )
    ).all()
    return {
        "open": len(rows),
        "incidents": [
            {
                "ref": f"INC-{i.number:04d}",
                "title": i.title,
                "priority": i.priority,
                "severity": i.severity,
                "status": i.status,
                "assigned": bool(i.assignee_id),
                "created_at": i.created_at.isoformat(),
            }
            for i in rows
        ],
    }


async def _response_pending(ctx: sk.Context) -> dict[str, Any]:
    from vexora.automation.response.models import ResponseAction

    rows = (
        await ctx.db.scalars(
            select(ResponseAction)
            .where(ResponseAction.status.in_(("requested", "approved")))
            .order_by(ResponseAction.created_at)
            .limit(20)
        )
    ).all()
    return {
        "count": len(rows),
        "actions": [
            {
                "status": a.status,
                "action": a.capability,
                "target": a.target,
                "system": a.connector_name,
                "requested_by": a.requested_by_label,
                "reason": a.reason[:200],
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
    }


def _uuid(v: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(v).strip())
    except ValueError as exc:
        raise sk.ToolError("expects an ID (UUID)") from exc


async def _incident_get(ctx: sk.Context, incident_id: str) -> dict[str, Any]:
    from vexora.soc_operations.incidents.models import Incident, IncidentEntry, IncidentTask
    from vexora.soc_operations.incidents.service import alert_ids_of

    i = await ctx.db.get(Incident, _uuid(incident_id))
    if i is None:
        raise sk.ToolError("no such incident")
    tasks = (
        await ctx.db.scalars(select(IncidentTask).where(IncidentTask.incident_id == i.id))
    ).all()
    notes = (
        await ctx.db.scalars(
            select(IncidentEntry)
            .where(IncidentEntry.incident_id == i.id)
            .order_by(IncidentEntry.created_at.desc())
            .limit(10)
        )
    ).all()
    return {
        "ref": f"INC-{i.number:04d}",
        "title": i.title,
        "summary": i.summary,
        "status": i.status,
        "priority": i.priority,
        "severity": i.severity,
        "category": i.category,
        "created_at": i.created_at.isoformat(),
        "alerts": len(await alert_ids_of(ctx.db, i.id)),
        "tasks": [{"title": t.title, "phase": t.phase, "status": t.status} for t in tasks],
        "recent_activity": [{"kind": e.kind, "body": (e.body or "")[:300]} for e in notes],
    }


PAGE_RE = re.compile(r"^/(alerts|incidents|investigations)/([0-9a-f-]{36})$")


def page_context(page: str | None) -> dict[str, Any] | None:
    """What the analyst is looking at, so 'this alert' can be resolved."""
    if not page:
        return None
    m = PAGE_RE.match(page.split("?")[0])
    if not m:
        return {"page": page[:200]}
    kind = {"alerts": "alert", "incidents": "incident", "investigations": "investigation"}[
        m.group(1)
    ]
    return {
        "page": page[:200],
        "viewing": kind,
        "id": m.group(2),
        "hint": f"'this {kind}' refers to {kind} id {m.group(2)}",
    }


EXTRA: dict[str, sk.Tool] = {
    t.name: t
    for t in [
        *copilot_tools.TOOLS,
        sk.Tool(
            "alerts.overview",
            "Alert overview",
            "Alert counts by severity and status, top titles and assets in the last hours.",
            "alerts.read",
            {"hours": "Look-back in hours (default 24)"},
            _alerts_overview,
        ),
        sk.Tool(
            "incidents.open",
            "Open incidents",
            "Incidents that are not closed.",
            "incidents.read",
            {},
            _incidents_open,
        ),
        sk.Tool(
            "incident.get",
            "Incident details",
            "One incident by ID: status, tasks and recent activity.",
            "incidents.read",
            {"incident_id": "Incident ID"},
            _incident_get,
        ),
        sk.Tool(
            "response.pending",
            "Pending response actions",
            "Response actions waiting for approval or execution.",
            "response.request",
            {},
            _response_pending,
        ),
    ]
}
COPILOT_TOOLS = [
    "ti.lookup",
    "ti.ip_reputation",
    "alerts.search",
    "entity.profile",
    "vulns.asset",
    "siem.find_value",
]


WORKFLOW_SOURCES = ("bundled", "signed", "custom")


async def skill_tools(db: AsyncSession, permissions: frozenset[str]) -> dict[str, sk.Tool]:
    """Enabled workflow skills the user may run, offered to the planner as tools."""
    from vexora.ai_intelligence.skills import engine
    from vexora.ai_intelligence.skills import manifest as mf
    from vexora.ai_intelligence.skills.models import Skill

    rows = (
        await db.scalars(
            select(Skill)
            .where(Skill.enabled.is_(True), Skill.source.in_(WORKFLOW_SOURCES))
            .order_by(Skill.name)
        )
    ).all()
    out: dict[str, sk.Tool] = {}
    for s in rows:
        try:
            m = mf.Manifest.model_validate(s.manifest)
        except ValueError:
            continue
        needed = {
            sk.TOOLS[x.tool].permission for x in m.steps if x.tool in sk.TOOLS and not x.optional
        }
        if not needed <= permissions or len(m.inputs) != 1:
            continue
        arg = next(iter(m.inputs))

        def runner(skill: Any = s, arg: str = arg) -> Any:
            async def run(ctx: sk.Context, **kw: Any) -> dict[str, Any]:
                shim = SimpleNamespace(
                    user=SimpleNamespace(id=ctx.user_id), actor=ctx.actor, permissions=permissions
                )
                r = await engine.run(
                    ctx.db, skill, {arg: kw.get(arg, "")}, auth=shim, allow_ai=False
                )
                return {
                    "skill": skill.name,
                    "version": skill.version,
                    "status": r.status,
                    "output": r.output,
                    "error": r.error,
                    "steps": [
                        {"title": x.get("title"), "status": x.get("status")} for x in r.steps
                    ],
                }

            return run

        out[f"skill:{s.skill_key}"] = sk.Tool(
            f"skill:{s.skill_key}",
            s.name,
            f"Skill: {s.description}",
            "skills.execute",
            {arg: m.inputs[arg].label or arg},
            runner(),
        )
    return out


def available_tools(permissions: frozenset[str]) -> dict[str, sk.Tool]:
    out = {k: sk.TOOLS[k] for k in COPILOT_TOOLS if sk.TOOLS[k].permission in permissions}
    for k, t in EXTRA.items():
        ok = t.permission in permissions or (
            k == "response.pending" and permissions & {"response.approve", "response.execute"}
        )
        if ok:
            out[k] = t
    return out


# --------------------------------------------------------------------------- helpers

TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{2,252}")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def indicators(text: str) -> list[tuple[str, str]]:
    """(kind, value) of IPs, domains, URLs, hashes and e-mails in free text."""
    out: list[tuple[str, str]] = []
    for tok in TOKEN_RE.findall(text):
        tok = tok.rstrip(".,:;)")
        kind = sk.indicator_kind(tok)
        if kind in ("ip", "domain", "url", "file_hash", "email") and (kind, tok) not in out:
            if kind == "domain" and "." not in tok.strip("."):
                continue
            out.append((kind, tok))
    return out[:10]


def _mask_types(found: list[tuple[str, str]]) -> list[tuple[str, str]]:
    m = {"ip": "ip", "domain": "domain", "url": "url", "email": "email"}
    return [(m[k], v) for k, v in found if k in m]


def _clip(obj: Any) -> Any:
    text = json.dumps(obj, default=str, ensure_ascii=False)  # UUIDs, datetimes → strings
    if len(text) <= RESULT_CHARS:
        return json.loads(text)
    return {"truncated": True, "json": text[:RESULT_CHARS]}


def _arg(tool: sk.Tool, value: str) -> dict[str, Any]:
    if not tool.args:
        return {}
    name = next(iter(tool.args))
    return {name: value} if value else {}


async def _run_tools(
    ctx: sk.Context, allowed: dict[str, sk.Tool], calls: list[dict[str, str]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    evidence: dict[str, Any] = {}
    ran: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for c in calls:
        name, value = c.get("tool", ""), (c.get("value") or "").strip()[:512]
        if (name, value) in seen or len(ran) >= MAX_CALLS:
            continue
        seen.add((name, value))
        t = allowed.get(name)
        if t is None:
            ran.append({"tool": name, "value": value, "error": "tool not available to you"})
            continue
        eid = f"E{len(evidence) + 1}"
        try:
            res = await asyncio.wait_for(t.run(ctx, **_arg(t, value)), TOOL_TIMEOUT)
            evidence[eid] = {"tool": name, "input": value, "result": _clip(res)}
            ran.append({"id": eid, "tool": name, "value": value, "reason": c.get("reason")})
        except (sk.ToolError, TimeoutError, TypeError) as exc:
            msg = "timed out" if isinstance(exc, TimeoutError) else str(exc)[:300]
            ran.append({"tool": name, "value": value, "error": msg})
    return evidence, ran


def _history(msgs: list[Any]) -> list[dict[str, str]]:
    return [{"role": m.role, "content": m.content[:1500]} for m in msgs[-HISTORY:]]


# --------------------------------------------------------------------------- ask


async def ask(
    db: AsyncSession,
    actor: Any,
    permissions: frozenset[str],
    conv: Any,
    question: str,
    page: str | None = None,
) -> Any:
    from vexora.ai_intelligence.copilot.models import CopilotMessage

    prior = (
        await db.scalars(
            select(CopilotMessage)
            .where(CopilotMessage.conversation_id == conv.id)
            .order_by(CopilotMessage.created_at)
        )
    ).all()
    history = _history(list(prior))
    db.add(
        CopilotMessage(
            id=uuid.uuid4(),
            conversation_id=conv.id,
            role="user",
            content=question,
            created_at=utcnow(),
        )
    )
    await db.commit()

    allowed = available_tools(permissions)
    if "skills.execute" in permissions:
        allowed |= await skill_tools(db, permissions)
    from vexora.ai_intelligence.skills import guidance

    # the quick copilot draws on the methodology of the whole SOC agent team
    team = (
        "copilot",
        *(f"copilot.{k}" for k in ("triage", "investigator", "responder", "intel", "hunter")),
    )
    methodology, skills_used = await guidance.for_question(db, question, agent_key=team)
    ctx = sk.Context(
        db=db, permissions=permissions, actor=actor, user_id=actor.user_id, ai_available=False
    )
    found = indicators(question)
    sensitive = _mask_types(found)
    data: dict[str, Any] = {"tools": [], "evidence": {}, "invocations": []}
    content = ""
    try:
        plan = await gateway.generate(
            task="copilot_plan",
            output_model=CopilotPlan,
            system=SYSTEM,
            instructions=PLAN_INSTRUCTIONS.format(n=MAX_CALLS),
            evidence={
                "tools": [
                    {
                        "name": t.name,
                        "description": t.description,
                        "argument": next(iter(t.args), None),
                    }
                    for t in allowed.values()
                ],
                "conversation": history,
                "current_page": page_context(page),
            },
            sensitive=sensitive,
            effort="low",
            question=question,
        )
        data["invocations"].append(str(plan.invocation_id))
        evidence, ran = await _run_tools(ctx, allowed, plan.output["tool_calls"])
        data["tools"], data["evidence"] = ran, evidence
        res = await gateway.generate(
            task="copilot_answer",
            output_model=CopilotAnswer,
            system=SYSTEM,
            instructions=ANSWER_INSTRUCTIONS + methodology,
            evidence={"tool_results": evidence, "conversation": history},
            sensitive=sensitive + sk._sensitive_values(evidence),
            effort="low",
            question=question,
        )
        data["invocations"].append(str(res.invocation_id))
        a = res.output
        valid = [e for e in a["evidence_ids"] if e in evidence]
        invalid = [e for e in a["evidence_ids"] if e not in evidence]
        content = a["answer"]
        data |= {
            "mode": "ai",
            "skills_applied": skills_used,
            "evidence_ids": valid,
            "confidence": a["confidence"],
            "limitations": a["limitations"],
            "follow_up_questions": a["follow_up_questions"][:3],
            "validation": [f"removed unknown evidence ids {invalid}"] if invalid else [],
            "ai": {
                "provider": res.provider_name,
                "model": res.model,
                "pseudonymized": res.pseudonymized,
                "entities_masked": res.entities_masked,
            },
        }
    except (gateway.LLMUnavailable, gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
        # Honest fallback: look up the indicators in the question, no narrative.
        calls = [
            {"tool": t, "value": v, "reason": "indicator in the question"}
            for k, v in found
            for t in (["ti.lookup", "alerts.search"] + (["ti.ip_reputation"] if k == "ip" else []))
        ]
        if data["evidence"]:  # the plan ran; only the answer failed: keep its results
            evidence, ran = data["evidence"], data["tools"]
        else:
            evidence, ran = await _run_tools(ctx, allowed, calls[: MAX_CALLS * 2])
        data |= {
            "mode": "lookup_only",
            "tools": ran,
            "evidence": evidence,
            "evidence_ids": list(evidence),
            "limitations": [f"AI answer unavailable: {exc}"],
        }
        content = f"The AI answer is unavailable ({exc}). " + (
            "Below are the raw tool results."
            if evidence
            else "Ask about a specific IP, domain, URL, hash or e-mail to get "
            "direct lookups without AI."
        )
    msg = CopilotMessage(
        id=uuid.uuid4(),
        conversation_id=conv.id,
        role="assistant",
        content=content,
        data=data,
        created_at=utcnow(),
    )
    db.add(msg)
    conv.updated_at = utcnow()
    audit.record(
        db,
        category="ai",
        action="copilot.ask",
        actor=actor,
        resource_type="copilot_conversation",
        resource_id=conv.id,
        details={
            "question_chars": len(question),
            "mode": data.get("mode"),
            "tools": [r["tool"] for r in data["tools"]],
            "invocations": data["invocations"],
        },
    )
    await db.commit()
    return msg
