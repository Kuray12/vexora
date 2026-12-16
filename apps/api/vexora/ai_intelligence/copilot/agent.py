"""Live SOC agent: route to a specialist, think in rounds, run tools, answer — streamed.

The copilot's one-shot ``ask`` stays for the quick panel. This is the interactive agent:

1. **Route.** The question goes to a specialist (L1 Triage Analyst, L2 Investigator,
   L2 Incident Responder, L2 Threat Intel Analyst, L3 Threat Hunter), chosen by the analyst
   (mode) or automatically from the question. An L1 agent may escalate to L2 mid-run.
2. **Rounds.** Each round the model sees the evidence so far and picks the next read-only
   tool calls (or decides it has enough). Calls run one by one with the *user's*
   permissions; every start/finish is streamed to the UI as it happens.
3. **Answer.** One final call answers from the evidence only and cites E1…En; unknown
   citations are removed, exactly like the one-shot copilot.

Everything stays read-only: the agent can recommend response actions, never run them.
The run is stored as a normal copilot message (with its steps), so it appears in the
conversation history and in the audit log. Stopping the stream stops the run.
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

from pydantic import Field
from sqlalchemy import select

from vexora.ai_intelligence.copilot import service as cs
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.llm.schemas import CopilotAnswer, _Strict
from vexora.ai_intelligence.skills import tools as sk
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker

MAX_TOTAL_CALLS = 14
MAX_CALLS_PER_ROUND = 5

AGENTS: dict[str, dict[str, Any]] = {
    "triage": {
        "name": "Triage Analyst",
        "level": "L1",
        "rounds": 2,
        "persona": "You are the L1 Triage Analyst. Decide quickly whether alerts are benign, "
        "suspicious or malicious: severity, asset, rule, repeats, IOC matches. Escalate to L2 "
        "when the evidence points to a real threat that needs correlation or a timeline.",
    },
    "investigator": {
        "name": "Investigator",
        "level": "L2",
        "rounds": 3,
        "persona": "You are the L2 Investigator. Correlate alerts, build the timeline, check "
        "threat intelligence and related assets, and conclude with a verdict and next steps.",
    },
    "responder": {
        "name": "Incident Responder",
        "level": "L2",
        "rounds": 3,
        "persona": "You are the L2 Incident Responder. Assess open incidents, scope and "
        "containment state, pending response approvals, and recommend containment and "
        "recovery steps (you recommend; humans approve and execute).",
    },
    "intel": {
        "name": "Threat Intel Analyst",
        "level": "L2",
        "rounds": 3,
        "persona": "You are the L2 Threat Intelligence Analyst. Enrich indicators, attribute "
        "activity to threat actors and techniques, and say what in this environment matches.",
    },
    "hunter": {
        "name": "Threat Hunter",
        "level": "L3",
        "rounds": 4,
        "persona": "You are the L3 Threat Hunter. Look beyond single alerts: spikes, rare "
        "values, ATT&CK techniques, hunting history and SIEM data. Form hypotheses, test them "
        "with tools, and separate confirmed findings from leads.",
    },
}

MODES: dict[str, str] = {
    "triage": "triage",
    "investigate": "investigator",
    "respond": "responder",
    "intel": "intel",
    "hunt": "hunter",
}

_ROUTES: list[tuple[str, re.Pattern[str]]] = [
    (
        "hunter",
        re.compile(
            r"\b(hunt|hunting|spike|anomal|beacon|lateral|persistence|c2|sweep|"
            r"rare|baseline|sigma)\w*",
            re.I,
        ),
    ),
    (
        "responder",
        re.compile(
            r"\b(incident|contain|isolat|block|respond|response|remediat|"
            r"approval|playbook|recover)\w*",
            re.I,
        ),
    ),
    (
        "intel",
        re.compile(
            r"\b(ioc|indicator|actor|apt\d*|campaign|malware|reputation|cve|"
            r"threat intel|ttp)\w*",
            re.I,
        ),
    ),
    (
        "investigator",
        re.compile(
            r"\b(investigat|correlat|timeline|root cause|why|what happened|"
            r"related|deep)\w*",
            re.I,
        ),
    ),
    ("triage", re.compile(r"\b(triage|alert|benign|false positive|fp|severity|noise)\w*", re.I)),
]


async def load_profiles() -> dict[str, dict[str, Any]]:
    """Effective agent settings: code defaults overlaid with the administrator's profile.

    The L2 investigator is the fallback for everything and cannot be disabled.
    """
    from vexora.ai_intelligence.copilot.models import CopilotAgentProfile

    async with get_sessionmaker()() as db:
        rows = {p.key: p for p in (await db.scalars(select(CopilotAgentProfile))).all()}
    out: dict[str, dict[str, Any]] = {}
    for k, a in AGENTS.items():
        p = rows.get(k)
        out[k] = {
            **a,
            "key": k,
            "enabled": True if k == "investigator" else (p.enabled if p else True),
            "persona": p.persona if p and p.persona else a["persona"],
            "rounds": p.rounds if p and p.rounds else a["rounds"],
            "tools": p.tools if p else None,
            "customized": bool(p and (p.persona or p.tools is not None or p.rounds)),
            "updated_at": p.updated_at if p else None,
        }
    return out


def route(question: str, mode: str | None, enabled: set[str] | None = None) -> tuple[str, str]:
    """(agent key, reason). An explicit mode wins; otherwise the strongest keyword match.

    A disabled agent is replaced by the L2 investigator (always enabled).
    """
    key, why = _route(question, mode)
    if enabled is not None and key not in enabled:
        return "investigator", f"{AGENTS[key]['name']} is disabled: routed to the L2 investigator"
    return key, why


def _route(question: str, mode: str | None) -> tuple[str, str]:
    if mode and mode in MODES:
        return MODES[mode], f"mode {mode} chosen by the analyst"
    scores = {k: len(p.findall(question)) for k, p in _ROUTES}
    best = max(scores, key=lambda k: scores[k])
    if scores[best] == 0:
        return "investigator", "general question: routed to the L2 investigator"
    topic = {
        "hunter": "threat hunting",
        "responder": "incident response",
        "intel": "threat intelligence",
        "investigator": "investigation",
        "triage": "alert triage",
    }[best]
    return best, f"the question is about {topic}"


class AgentRound(_Strict):
    thought: str = Field(max_length=600)  # one or two sentences, shown to the analyst
    tool_calls: list[cs.ToolCall] = Field(max_length=8)
    enough_evidence: bool
    escalate: bool


ROUND_INSTRUCTIONS = """{persona}

You work in rounds (this is round {round} of at most {rounds}). Based on the analyst's \
question, the conversation and the evidence gathered so far, write a short "thought" (what \
you know and what you will check next, 1-2 sentences, no secrets) and choose up to {n} next \
tool calls from the tool list (names only; argument in "value", "" if none). Do not repeat a \
call that is already in the evidence. Set "enough_evidence" true and return no calls when the \
evidence answers the question. {escalation}Alert, incident and investigation IDs are UUIDs; \
when the analyst says "this", use the id in current_page."""

ANSWER_INSTRUCTIONS = """{persona}

Answer the analyst from the tool results (E1, E2, …) and the conversation. Cite the evidence \
ids you relied on. Structure: a one-line verdict or summary first, then the findings, then \
recommended next steps (response actions are recommendations for a human to approve). If the \
results do not answer the question, say so and say what would. Facts about the environment \
must come from the results; general knowledge may explain them but is not an observation. \
Max ~300 words. Suggest up to 3 follow-up questions."""


def summarize(result: Any) -> str:
    """One short line for the step list: counts and the first scalar facts of a result."""
    if isinstance(result, dict):
        if result.get("truncated"):
            return "large result (truncated for the model)"
        parts: list[str] = []
        for k, v in result.items():
            if isinstance(v, list):
                parts.append(f"{len(v)} {k}")
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                parts.append(f"{k} {v}")
            elif (
                isinstance(v, str)
                and len(v) <= 40
                and k in ("status", "verdict", "severity", "health", "name", "title")
            ):
                parts.append(f"{k} {v}")
            if len(parts) >= 3:
                break
        return ", ".join(parts) or f"{len(result)} fields"
    if isinstance(result, list):
        return f"{len(result)} items"
    return str(result)[:80]


def _sse(event: dict[str, Any]) -> str:
    import json

    return f"data: {json.dumps(event, default=str, ensure_ascii=False)}\n\n"


async def stream(
    actor: Any,
    permissions: frozenset[str],
    conversation_id: uuid.UUID,
    question: str,
    page: str | None = None,
    mode: str | None = None,
) -> AsyncIterator[str]:
    """Server-sent events for one agent run. Persists the run when it ends or is stopped."""
    from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage
    from vexora.ai_intelligence.skills import guidance

    profiles = await load_profiles()
    key, why = route(question, mode, {k for k, p in profiles.items() if p["enabled"]})
    agent = profiles[key]
    data: dict[str, Any] = {
        "mode": "ai",
        "agent": {"key": key, "name": agent["name"], "level": agent["level"]},
        "routing": {
            "auto": not (mode and mode in MODES),
            "reason": why,
            "agent": {"key": key, "name": agent["name"], "level": agent["level"]},
        },
        "rounds": [],
        "tools": [],
        "evidence": {},
        "invocations": [],
        "escalations": [],
    }
    content = ""
    state = "running"
    started = time.monotonic()
    evidence: dict[str, Any] = {}
    seen: set[tuple[str, str]] = set()
    async with get_sessionmaker()() as db:
        conv = await db.get(CopilotConversation, conversation_id)
        prior = (
            await db.scalars(
                select(CopilotMessage)
                .where(CopilotMessage.conversation_id == conversation_id)
                .order_by(CopilotMessage.created_at)
            )
        ).all()
        history = cs._history(list(prior))
        db.add(
            CopilotMessage(
                id=uuid.uuid4(),
                conversation_id=conversation_id,
                role="user",
                content=question,
                created_at=utcnow(),
            )
        )
        await db.commit()
        yield _sse(
            {
                "type": "start",
                "conversation": {
                    "id": str(conversation_id),
                    "title": conv.title if conv else question[:120],
                },
                "agent": data["agent"],
                "routing": data["routing"],
            }
        )
        try:
            everything = cs.available_tools(permissions)
            if "skills.execute" in permissions:
                everything |= await cs.skill_tools(db, permissions)

            from vexora.ai_intelligence.knowledge import service as kb

            def tools_for(a: dict[str, Any]) -> dict[str, Any]:
                base = (
                    everything
                    if a["tools"] is None
                    else {k: v for k, v in everything.items() if k in set(a["tools"])}
                )
                # Knowledge base, scoped to this agent; same permission as the knowledge API.
                if kb.KB_READ in permissions:
                    base = {**base, "kb.search": kb.tool(a["key"])}
                return base

            allowed = tools_for(agent)
            methodology, skills_used = await guidance.for_question(
                db, question, agent_key=("copilot", f"copilot.{key}")
            )
            data["skills_applied"] = skills_used
            ctx = sk.Context(
                db=db,
                permissions=permissions,
                actor=actor,
                user_id=actor.user_id,
                ai_available=False,
            )
            sensitive = cs._mask_types(cs.indicators(question))
            # Round 0: the organisation's own knowledge (SOPs, runbooks) for this agent, if any.
            if "kb.search" in allowed and await kb.has_docs(db, key):
                data["rounds"].append(
                    {
                        "round": 0,
                        "agent": key,
                        "thought": "Check our own runbooks and notes first.",
                        "calls": 1,
                    }
                )
                yield _sse({"type": "thinking", "round": 0, "agent": data["agent"]})
                yield _sse(
                    {
                        "type": "thought",
                        "round": 0,
                        "text": "Check our own runbooks and notes first.",
                    }
                )
                eid, t0 = f"E{len(evidence) + 1}", time.monotonic()
                yield _sse(
                    {
                        "type": "step",
                        "n": 1,
                        "status": "running",
                        "id": eid,
                        "tool": "kb.search",
                        "title": "Knowledge base",
                        "value": question[:200],
                        "round": 0,
                    }
                )
                res = await allowed["kb.search"].run(ctx, query=question)
                clipped = cs._clip(res)
                summary = f"{len(res['passages'])} passages from {res['documents']} documents"
                seen.add(("kb.search", question[:512]))
                evidence[eid] = {
                    "tool": "kb.search",
                    "input": question[:200],
                    "result": clipped,
                    "summary": summary,
                }
                run = {
                    "id": eid,
                    "tool": "kb.search",
                    "value": question[:200],
                    "round": 0,
                    "reason": "internal knowledge first",
                    "summary": summary,
                    "ms": int((time.monotonic() - t0) * 1000),
                }
                data["tools"].append(run)
                yield _sse({"type": "step", "n": 1, "status": "done", **run, "result": clipped})
            rnd = 0
            while rnd < agent["rounds"] and len(data["tools"]) < MAX_TOTAL_CALLS:
                rnd += 1
                tool_list = [
                    {
                        "name": t.name,
                        "description": t.description,
                        "argument": next(iter(t.args), None),
                    }
                    for t in allowed.values()
                ]
                yield _sse({"type": "thinking", "round": rnd, "agent": data["agent"]})
                plan = await gateway.generate(
                    task="copilot_agent_round",
                    output_model=AgentRound,
                    system=cs.SYSTEM,
                    instructions=ROUND_INSTRUCTIONS.format(
                        persona=agent["persona"],
                        round=rnd,
                        rounds=agent["rounds"],
                        n=MAX_CALLS_PER_ROUND,
                        escalation=(
                            'Set "escalate" true if this needs an L2 investigation. '
                            if agent["level"] == "L1"
                            else 'Keep "escalate" false. '
                        ),
                    ),
                    evidence={
                        "tools": tool_list,
                        "conversation": history,
                        "current_page": cs.page_context(page),
                        "evidence_so_far": {
                            k: {"tool": v["tool"], "input": v["input"], "summary": v["summary"]}
                            for k, v in evidence.items()
                        },
                    },
                    sensitive=sensitive,
                    effort="low",
                    question=question,
                )
                data["invocations"].append(str(plan.invocation_id))
                p = plan.output
                calls = [c for c in p["tool_calls"]][:MAX_CALLS_PER_ROUND]
                data["rounds"].append(
                    {"round": rnd, "agent": key, "thought": p["thought"], "calls": len(calls)}
                )
                yield _sse({"type": "thought", "round": rnd, "text": p["thought"]})
                for c in calls:
                    name, value = c["tool"], (c.get("value") or "").strip()[:512]
                    if (name, value) in seen or len(data["tools"]) >= MAX_TOTAL_CALLS:
                        continue
                    seen.add((name, value))
                    t = allowed.get(name)
                    step_no = len(data["tools"]) + 1
                    if t is None:
                        run = {
                            "tool": name,
                            "value": value,
                            "round": rnd,
                            "error": "tool not available to you",
                        }
                        data["tools"].append(run)
                        yield _sse({"type": "step", "n": step_no, "status": "error", **run})
                        continue
                    eid = f"E{len(evidence) + 1}"
                    yield _sse(
                        {
                            "type": "step",
                            "n": step_no,
                            "status": "running",
                            "id": eid,
                            "tool": name,
                            "title": t.title,
                            "value": value,
                            "round": rnd,
                            "reason": c.get("reason"),
                        }
                    )
                    t0 = time.monotonic()
                    try:
                        res = await asyncio.wait_for(
                            t.run(ctx, **cs._arg(t, value)), cs.TOOL_TIMEOUT
                        )
                        clipped = cs._clip(res)
                        summary = summarize(clipped)
                        evidence[eid] = {
                            "tool": name,
                            "input": value,
                            "result": clipped,
                            "summary": summary,
                        }
                        run = {
                            "id": eid,
                            "tool": name,
                            "value": value,
                            "round": rnd,
                            "reason": c.get("reason"),
                            "summary": summary,
                            "ms": int((time.monotonic() - t0) * 1000),
                        }
                        data["tools"].append(run)
                        yield _sse(
                            {
                                "type": "step",
                                "n": step_no,
                                "status": "done",
                                **run,
                                "result": clipped,
                            }
                        )
                    except (sk.ToolError, TimeoutError, TypeError) as exc:
                        msg = "timed out" if isinstance(exc, TimeoutError) else str(exc)[:300]
                        run = {"tool": name, "value": value, "round": rnd, "error": msg}
                        data["tools"].append(run)
                        yield _sse({"type": "step", "n": step_no, "status": "error", **run})
                if p["escalate"] and agent["level"] == "L1":
                    key, agent = "investigator", profiles["investigator"]
                    allowed = tools_for(agent)
                    esc = {"from": data["agent"]["name"], "to": agent["name"], "round": rnd}
                    data["escalations"].append(esc)
                    data["agent"] = {"key": key, "name": agent["name"], "level": agent["level"]}
                    yield _sse({"type": "escalate", **esc, "agent": data["agent"]})
                    continue
                if p["enough_evidence"] or not calls:
                    break
            yield _sse({"type": "answering", "evidence": len(evidence)})
            res = await gateway.generate(
                task="copilot_agent_answer",
                output_model=CopilotAnswer,
                system=cs.SYSTEM,
                instructions=ANSWER_INSTRUCTIONS.format(persona=agent["persona"]) + methodology,
                evidence={
                    "tool_results": {
                        k: {kk: vv for kk, vv in v.items() if kk != "summary"}
                        for k, v in evidence.items()
                    },
                    "conversation": history,
                },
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
            state = "completed"
        except (gateway.LLMUnavailable, gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
            state = "failed"
            data["mode"] = "lookup_only" if data["tools"] else "unavailable"
            data["limitations"] = [f"AI unavailable: {exc}"]
            content = f"The AI agent could not finish ({exc})." + (
                " The tool results gathered so far are listed below." if data["tools"] else ""
            )
        except (asyncio.CancelledError, GeneratorExit):
            state = "stopped"
            content = "Stopped by the analyst. The steps completed so far are listed below."
            data["limitations"] = ["run stopped before the answer"]
            raise
        finally:
            data["evidence"] = {
                k: {"tool": v["tool"], "input": v["input"], "result": v["result"]}
                for k, v in evidence.items()
            }
            data |= {"state": state, "duration_ms": int((time.monotonic() - started) * 1000)}
            msg_id = uuid.uuid4()
            await asyncio.shield(_persist(conversation_id, msg_id, content, data, actor))
            if state != "stopped":
                yield _sse(
                    {
                        "type": "answer",
                        "message": {
                            "id": str(msg_id),
                            "role": "assistant",
                            "content": content,
                            "data": data,
                            "created_at": utcnow().isoformat(),
                        },
                    }
                )
                yield _sse({"type": "done", "state": state})


async def _persist(
    cid: uuid.UUID, mid: uuid.UUID, content: str, data: dict[str, Any], actor: Any
) -> None:
    from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage

    async with get_sessionmaker()() as db:
        db.add(
            CopilotMessage(
                id=mid,
                conversation_id=cid,
                role="assistant",
                content=content,
                data=data,
                created_at=utcnow(),
            )
        )
        conv = await db.get(CopilotConversation, cid)
        if conv is not None:
            conv.updated_at = utcnow()
        audit.record(
            db,
            category="ai",
            action="copilot.agent_run",
            actor=actor,
            resource_type="copilot_conversation",
            resource_id=cid,
            details={
                "agent": data.get("agent", {}).get("key"),
                "state": data.get("state"),
                "escalations": len(data.get("escalations", [])),
                "tools": [r["tool"] for r in data.get("tools", [])],
                "invocations": data.get("invocations", []),
            },
        )
        await db.commit()
