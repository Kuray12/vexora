"""AI Copilot API. Conversations are private: only their owner can read or delete them."""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.copilot import service
from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage
from vexora.api.errors import NotFound, RateLimited
from vexora.core.identity.deps import AuthContext, require_any_permission, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/copilot", tags=["copilot"])
DB = Annotated[AsyncSession, Depends(get_db)]
AI = require_permission("ai.execute")
# The agent team is configured in AI Settings: readable with either permission.
TEAM = require_any_permission("ai.execute", "ai.settings")


def _conv(c: CopilotConversation) -> dict[str, Any]:
    return {"id": c.id, "title": c.title, "created_at": c.created_at, "updated_at": c.updated_at}


def _msg(m: CopilotMessage) -> dict[str, Any]:
    return {
        "id": m.id,
        "role": m.role,
        "content": m.content,
        "data": m.data,
        "created_at": m.created_at,
    }


async def _own(db: AsyncSession, cid: uuid.UUID, auth: AuthContext) -> CopilotConversation:
    c = await db.get(CopilotConversation, cid)
    if c is None or c.user_id != auth.actor.user_id:
        raise NotFound("Conversation not found")  # never reveal others' conversations
    return c


@router.get("/tools")
async def tools(db: DB, auth: AuthContext = Depends(AI)) -> list[dict[str, Any]]:
    found = service.available_tools(auth.permissions)
    if "skills.execute" in auth.permissions:
        found |= await service.skill_tools(db, auth.permissions)
    return [
        {"name": t.name, "title": t.title, "description": t.description} for t in found.values()
    ]


@router.get("/conversations")
async def conversations(db: DB, auth: AuthContext = Depends(AI)) -> list[dict[str, Any]]:
    rows = (
        await db.scalars(
            select(CopilotConversation)
            .where(CopilotConversation.user_id == auth.actor.user_id)
            .order_by(CopilotConversation.updated_at.desc())
            .limit(50)
        )
    ).all()
    return [_conv(c) for c in rows]


@router.get("/conversations/{cid}")
async def conversation(cid: uuid.UUID, db: DB, auth: AuthContext = Depends(AI)) -> dict[str, Any]:
    c = await _own(db, cid, auth)
    msgs = (
        await db.scalars(
            select(CopilotMessage)
            .where(CopilotMessage.conversation_id == c.id)
            .order_by(CopilotMessage.created_at)
        )
    ).all()
    return {**_conv(c), "messages": [_msg(m) for m in msgs]}


@router.delete("/conversations/{cid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_conversation(cid: uuid.UUID, db: DB, auth: AuthContext = Depends(AI)) -> None:
    c = await _own(db, cid, auth)
    await db.execute(delete(CopilotConversation).where(CopilotConversation.id == c.id))
    await db.commit()


class AskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=2, max_length=4000)
    conversation_id: uuid.UUID | None = None
    page: str | None = Field(default=None, max_length=300)  # where the question was asked


_busy: set[uuid.UUID] = set()


@router.post("/ask")
async def ask(body: AskIn, db: DB, auth: AuthContext = Depends(AI)) -> dict[str, Any]:
    """Ask a question (new conversation unless one is given). Returns the assistant reply."""
    uid = auth.actor.user_id
    if uid in _busy:
        raise RateLimited("Wait for your previous question to finish.")
    if body.conversation_id:
        c = await _own(db, body.conversation_id, auth)
    else:
        c = CopilotConversation(
            id=uuid.uuid4(),
            user_id=uid,
            title=" ".join(body.question.split())[:120],
            created_at=utcnow(),
            updated_at=utcnow(),
        )
        db.add(c)
        await db.commit()
    _busy.add(uid)
    try:
        m = await service.ask(
            db, auth.actor, auth.permissions, c, body.question.strip(), page=body.page
        )
    finally:
        _busy.discard(uid)
    return {"conversation": _conv(c), "message": _msg(m)}


class AgentIn(AskIn):
    mode: str | None = Field(default=None, pattern=r"^(triage|investigate|respond|intel|hunt)$")


TOOL_GROUPS = {
    "alerts": "Alerts & triage",
    "alert": "Alerts & triage",
    "entity": "Investigations",
    "investigations": "Investigations",
    "investigation": "Investigations",
    "incidents": "Incidents",
    "incident": "Incidents",
    "timeline": "Event timeline",
    "ti": "Threat intelligence",
    "threat_actor": "Threat intelligence",
    "ioc": "Threat intelligence",
    "hunting": "Threat hunting",
    "siem": "SIEM queries",
    "vulns": "Vulnerabilities",
    "integrations": "Platform health",
    "response": "Response",
    "skill": "Skills",
}


def _group(name: str) -> str:
    head = name.split(":", 1)[0] if name.startswith("skill:") else name.split(".", 1)[0]
    return TOOL_GROUPS.get(head, "Other")


async def _catalog(db: AsyncSession) -> list[dict[str, Any]]:
    """Every tool an agent can be given (independent of the permissions of the viewer)."""
    from vexora.core.rbac.registry import ALL_PERMISSION_CODES

    tools = service.available_tools(ALL_PERMISSION_CODES) | await service.skill_tools(
        db, ALL_PERMISSION_CODES
    )
    return [
        {"name": t.name, "title": t.title, "description": t.description, "group": _group(t.name)}
        for t in tools.values()
    ]


class ProfileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    persona: str | None = Field(default=None, max_length=4000)  # None or "": default persona
    tools: list[str] | None = Field(default=None, max_length=200)  # None: all tools
    rounds: int | None = Field(default=None, ge=1, le=6)


class SkillsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skill_keys: list[str] = Field(max_length=200)


@router.get("/agents")
async def agents(db: DB, auth: AuthContext = Depends(TEAM)) -> dict[str, Any]:
    """The SOC agent team: escalation chain, effective settings and 7-day activity."""
    from datetime import timedelta

    from sqlalchemy import func

    from vexora.ai_intelligence.copilot import agent as ag
    from vexora.ai_intelligence.skills.models import Skill

    profiles = await ag.load_profiles()
    catalog = await _catalog(db)
    since = utcnow() - timedelta(days=7)
    first = CopilotMessage.data["routing"]["agent"]["key"].astext
    last = CopilotMessage.data["agent"]["key"].astext
    recent = (CopilotMessage.role == "assistant", CopilotMessage.created_at >= since)
    routed = dict(
        (await db.execute(select(first, func.count()).where(*recent).group_by(first))).all()
    )
    finished = dict(
        (await db.execute(select(last, func.count()).where(*recent).group_by(last))).all()
    )
    skills = (await db.scalars(select(Skill).where(Skill.enabled.is_(True)))).all()
    shared = [s.skill_key for s in skills if "copilot" in (s.agents or [])]
    from vexora.ai_intelligence.knowledge.models import KnowledgeDoc

    kdocs = (
        (await db.execute(select(KnowledgeDoc.agents).where(KnowledgeDoc.enabled.is_(True))))
        .scalars()
        .all()
    )
    kb_shared = sum(1 for a in kdocs if not a)
    out = []
    for k, p in profiles.items():
        assigned = [s.skill_key for s in skills if f"copilot.{k}" in (s.agents or [])]
        out.append(
            {
                "key": k,
                "name": p["name"],
                "level": p["level"],
                "enabled": p["enabled"],
                "can_disable": k != "investigator",
                "persona": p["persona"],
                "default_persona": ag.AGENTS[k]["persona"],
                "rounds": p["rounds"],
                "default_rounds": ag.AGENTS[k]["rounds"],
                "tools": p["tools"],
                "tool_count": len(catalog) if p["tools"] is None else len(p["tools"]),
                "skills": assigned,
                "shared_skills": len(shared),
                # knowledge base documents this agent searches: its own + shared with all
                "knowledge": sum(1 for a in kdocs if a and k in a),
                "shared_knowledge": kb_shared,
                "customized": p["customized"],
                "updated_at": p["updated_at"],
                "runs_7d": int(routed.get(k, 0)),
                "finished_7d": int(finished.get(k, 0)),
            }
        )
    return {
        "agents": out,
        "modes": ag.MODES,
        "chain": [
            {
                "level": "L1",
                "agents": ["triage"],
                "rule": "Escalates to the L2 investigator when evidence points to a real threat",
            },
            {
                "level": "L2",
                "agents": ["investigator", "responder", "intel"],
                "rule": "Correlates, responds and enriches; the investigator is the fallback",
            },
            {
                "level": "L3",
                "agents": ["hunter"],
                "rule": "Proactive hunting across alerts, SIEM data and ATT&CK",
            },
        ],
        "tool_total": len(catalog),
    }


@router.get("/agents/tools")
async def agent_tools(db: DB, auth: AuthContext = Depends(TEAM)) -> list[dict[str, Any]]:
    return await _catalog(db)


# A custom persona is operator guidance placed in the agent's instructions (the platform's
# safety rules stay in the system prompt). It must not open or close the evidence fence or
# carry control characters that could hide text from the reviewer of the audit entry.
_PERSONA_FORBIDDEN = re.compile(r"</?\s*evidence\b|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", re.I)


def _check_persona(persona: str) -> None:
    from vexora.api.errors import ValidationFailed

    if _PERSONA_FORBIDDEN.search(persona):
        raise ValidationFailed("The persona may not contain <evidence> tags or control characters.")


def _sha(text: str | None) -> str | None:
    return hashlib.sha256(text.encode()).hexdigest() if text else None


@router.put("/agents/{key}")
async def update_agent(
    key: str,
    body: ProfileIn,
    db: DB,
    auth: AuthContext = Depends(require_any_permission("ai.settings", "ai.manage")),
) -> dict[str, Any]:
    from vexora.ai_intelligence.copilot import agent as ag
    from vexora.ai_intelligence.copilot.models import CopilotAgentProfile
    from vexora.api.errors import ValidationFailed
    from vexora.core.audit import service as audit

    if key not in ag.AGENTS:
        raise NotFound("Unknown agent")
    if key == "investigator" and not body.enabled:
        raise ValidationFailed("The L2 investigator is the fallback agent and cannot be disabled.")
    known = {t["name"] for t in await _catalog(db)}
    if body.tools is not None:
        unknown = sorted(set(body.tools) - known)
        if unknown:
            raise ValidationFailed("Unknown tools", details={"problems": unknown[:20]})
        if not body.tools:
            raise ValidationFailed("An agent needs at least one tool.")
    persona = (body.persona or "").strip() or None
    if persona is not None:
        _check_persona(persona)
    p = await db.get(CopilotAgentProfile, key)
    if p is None:
        p = CopilotAgentProfile(key=key)
        db.add(p)
    previous = p.persona
    p.enabled, p.persona, p.tools, p.rounds = body.enabled, persona, body.tools, body.rounds
    p.updated_by_id, p.updated_at = auth.actor.user_id, utcnow()
    audit.record(
        db,
        category="ai",
        action="copilot.agent_update",
        actor=auth.actor,
        resource_type="copilot_agent",
        resource_id=key,
        details={
            "enabled": body.enabled,
            "persona_customized": persona is not None,
            # The persona is injected into every user's agent prompt, so the audit trail
            # keeps the text itself (bounded by ProfileIn) and what it replaced.
            "persona_changed": persona != previous,
            "persona": persona,
            "persona_sha256": _sha(persona),
            "previous_persona_sha256": _sha(previous),
            "tools": None if body.tools is None else len(body.tools),
            "rounds": body.rounds,
        },
    )
    await db.commit()
    return {"key": key, "enabled": p.enabled}


@router.get("/agents/{key}/skills")
async def agent_skills(key: str, db: DB, auth: AuthContext = Depends(TEAM)) -> list[dict[str, Any]]:
    """Instruction skills (SKILL.md methodology) and whether this agent applies them."""
    from vexora.ai_intelligence.copilot import agent as ag
    from vexora.ai_intelligence.skills.guidance import INSTRUCTION_SOURCES
    from vexora.ai_intelligence.skills.models import Skill

    if key not in ag.AGENTS:
        raise NotFound("Unknown agent")
    rows = (
        await db.scalars(
            select(Skill).where(Skill.source.in_(INSTRUCTION_SOURCES)).order_by(Skill.name)
        )
    ).all()
    return [
        {
            "key": s.skill_key,
            "name": s.name,
            "description": s.description,
            "version": s.version,
            "enabled": s.enabled,
            "tags": (s.manifest or {}).get("tags") or [],
            "assigned": f"copilot.{key}" in (s.agents or []),
            "shared": "copilot" in (s.agents or []),
        }
        for s in rows
    ]


@router.put("/agents/{key}/skills")
async def set_agent_skills(
    key: str,
    body: SkillsIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    from vexora.ai_intelligence.copilot import agent as ag
    from vexora.ai_intelligence.skills.guidance import INSTRUCTION_SOURCES
    from vexora.ai_intelligence.skills.models import Skill
    from vexora.core.audit import service as audit

    if key not in ag.AGENTS:
        raise NotFound("Unknown agent")
    tag = f"copilot.{key}"
    wanted = set(body.skill_keys)
    rows = (await db.scalars(select(Skill).where(Skill.source.in_(INSTRUCTION_SOURCES)))).all()
    changed = []
    for s in rows:
        has = tag in (s.agents or [])
        if (s.skill_key in wanted) != has:
            s.agents = [a for a in (s.agents or []) if a != tag] + ([] if has else [tag])
            changed.append(s.skill_key)
    audit.record(
        db,
        category="ai",
        action="copilot.agent_skills",
        actor=auth.actor,
        resource_type="copilot_agent",
        resource_id=key,
        details={"assigned": sorted(wanted), "changed": changed},
    )
    await db.commit()
    return {"key": key, "assigned": sorted(wanted & {s.skill_key for s in rows})}


@router.post("/agent/stream")
async def agent_stream(body: AgentIn, db: DB, auth: AuthContext = Depends(AI)) -> Any:
    """Run the live agent; server-sent events (start, thought, step, escalate, answer, done).

    Closing the connection stops the run; what was done so far is kept in the conversation.
    """
    from fastapi.responses import StreamingResponse

    from vexora.ai_intelligence.copilot import agent as ag

    uid = auth.actor.user_id
    if uid in _busy:
        raise RateLimited("Wait for your previous question to finish.")
    if body.conversation_id:
        c = await _own(db, body.conversation_id, auth)
    else:
        c = CopilotConversation(
            id=uuid.uuid4(),
            user_id=uid,
            title=" ".join(body.question.split())[:120],
            created_at=utcnow(),
            updated_at=utcnow(),
        )
        db.add(c)
        await db.commit()
    cid = c.id
    actor, permissions = auth.actor, auth.permissions

    async def events() -> Any:
        _busy.add(uid)
        try:
            async for chunk in ag.stream(
                actor, permissions, cid, body.question.strip(), page=body.page, mode=body.mode
            ):
                yield chunk
        finally:
            _busy.discard(uid)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
