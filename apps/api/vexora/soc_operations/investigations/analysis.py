"""Queued AI work for investigations, executed by the worker process.

* ``analysis``: full investigation report over the linked alerts plus related
  alerts (same validation as the Investigation Analyst agent).
* ``copilot``: one analyst question, answered only from this investigation's
  evidence, notes and previous answers, with verified citations.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.llm import evidence as ev
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.llm.schemas import CopilotAnswer, InvestigationReport
from vexora.ai_intelligence.orchestration import reasoning
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationAnalysis,
    InvestigationEntry,
)

log = logging.getLogger("vexora.soc_operations.investigations")

LEASE = timedelta(minutes=10)
MAX_ATTEMPTS = 2
MAX_PRIMARY = 20

ANALYSIS_SYSTEM = reasoning.INVESTIGATION_SYSTEM + (
    "\nThe primary alerts were grouped into this investigation by an analyst; they may or "
    "may not belong to the same incident. Say so if they look unrelated."
)

COPILOT_SYSTEM = """Task: answer an analyst's question about one investigation.
Use only the evidence: alerts (cite their ids), entity history, the latest AI analysis, \
analyst notes and the earlier conversation. If the evidence does not answer the question, \
say so plainly and list what would be needed. Keep answers concise (max ~200 words). \
You cannot run searches, change data or take actions; suggest them instead."""

COPILOT_INSTRUCTIONS = """Answer the analyst question below. Return: the answer, the evidence \
ids you relied on, your confidence, limitations, and up to 3 useful follow-up questions."""


async def claim(db: AsyncSession, limit: int) -> list[uuid.UUID]:
    """Claim queued work (or work whose worker died) with SKIP LOCKED."""
    now = utcnow()
    rows = (
        await db.scalars(
            select(InvestigationAnalysis)
            .where(
                or_(
                    InvestigationAnalysis.status == "queued",
                    and_(
                        InvestigationAnalysis.status == "running",
                        InvestigationAnalysis.lease_expires_at < now,
                        InvestigationAnalysis.attempts < MAX_ATTEMPTS,
                    ),
                )
            )
            .order_by(InvestigationAnalysis.created_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    ).all()
    for a in rows:
        a.status, a.started_at, a.lease_expires_at = "running", now, now + LEASE
        a.attempts += 1
    await db.commit()
    return [a.id for a in rows]


async def fail_expired(db: AsyncSession) -> None:
    """Work that exhausted its attempts after worker crashes is marked failed."""
    rows = (
        await db.scalars(
            select(InvestigationAnalysis).where(
                InvestigationAnalysis.status == "running",
                InvestigationAnalysis.lease_expires_at < utcnow(),
                InvestigationAnalysis.attempts >= MAX_ATTEMPTS,
            )
        )
    ).all()
    for a in rows:
        a.status, a.finished_at, a.error = "failed", utcnow(), "worker stopped during execution"
    if rows:
        await db.commit()


async def _context(db: AsyncSession, inv: Investigation) -> dict[str, Any]:
    entries = (
        await db.scalars(
            select(InvestigationEntry)
            .where(InvestigationEntry.investigation_id == inv.id)
            .order_by(InvestigationEntry.created_at.desc())
            .limit(60)
        )
    ).all()
    notes = [e.body for e in entries if e.kind == "note" and e.body][:10]
    latest = next((e.data for e in entries if e.kind == "ai_analysis"), None)
    convo: list[dict[str, str]] = []
    for e in reversed(entries):
        if e.kind == "copilot_question" and e.body:
            convo.append({"analyst": e.body})
        elif e.kind == "copilot_answer" and e.body:
            convo.append({"copilot": e.body})
    return {
        "investigation": {"title": inv.title, "description": inv.description, "status": inv.status},
        "analyst_notes": notes,
        "latest_ai_analysis": None
        if not latest
        else {
            "assessment": latest.get("assessment"),
            "summary": latest.get("summary"),
        },
        "conversation": convo[-6:],
    }


async def execute(analysis_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as db:
        job = await db.get(InvestigationAnalysis, analysis_id)
        if job is None or job.status != "running":
            return "skipped"
        inv = await db.get(Investigation, job.investigation_id)
        assert inv is not None
        alert_ids = list(
            (
                await db.scalars(
                    select(InvestigationAlert.alert_id).where(
                        InvestigationAlert.investigation_id == inv.id
                    )
                )
            ).all()
        )
        pack = await ev.build(
            db,
            run_id=None,
            trigger={},
            alert_ids=alert_ids or [uuid.uuid4()],
            related_limit=40 if job.kind == "analysis" else 20,
            primary_limit=MAX_PRIMARY,
        )
        extra = await _context(db, inv) if job.kind == "copilot" else {}
        kind, question, number = job.kind, job.question, inv.number
        requested_by = job.requested_by_id
    from vexora.ai_intelligence.llm.attribution import acting_for

    acting_for(requested_by)

    output: dict[str, Any] | None = None
    body: str | None = None
    error: str | None = None
    invocation_id: uuid.UUID | None = None
    try:
        if pack.empty:
            raise _NoEvidence("this investigation has no linked alerts to analyse")
        from vexora.ai_intelligence.skills import guidance as skill_guidance

        async with get_sessionmaker()() as gdb:
            role_guidance, skills_used = await skill_guidance.for_agent(
                gdb, "investigation_analyst"
            )
        if kind == "analysis":
            res = await gateway.generate(
                task="investigation_analysis",
                output_model=InvestigationReport,
                system=ANALYSIS_SYSTEM,
                instructions=reasoning.INVESTIGATION_INSTRUCTIONS + role_guidance,
                evidence=pack.as_payload(),
                sensitive=pack.sensitive,
                effort="medium",
            )
            output = reasoning.investigation_output(res, pack)
            output["skills_applied"] = skills_used
            body = output["summary"]
        else:
            res = await gateway.generate(
                task="investigation_copilot",
                output_model=CopilotAnswer,
                system=COPILOT_SYSTEM,
                instructions=COPILOT_INSTRUCTIONS + role_guidance,
                evidence={**pack.as_payload(), **extra},
                sensitive=pack.sensitive,
                effort="low",
                question=question,
            )
            a = res.output
            valid, invalid = ev.verify_citations(a["evidence_ids"], pack)
            output = {
                **a,
                "evidence_ids": valid,
                "evidence_refs": {k: str(v) for k, v in pack.ids.items()},
                "validation": [f"removed unknown evidence ids {invalid}"] if invalid else [],
                "ai": {
                    "invocation_id": str(res.invocation_id),
                    "provider": res.provider_name,
                    "model": res.model,
                    "pseudonymized": res.pseudonymized,
                    "entities_masked": res.entities_masked,
                },
            }
            body = a["answer"]
        invocation_id = res.invocation_id
    except _NoEvidence as exc:
        error = str(exc)
    except gateway.LLMUnavailable:
        error = (
            "No active AI provider with a passing connection test (Integrations → LLM Providers)."
        )
    except (gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
        error = str(exc)[:1000]
    except Exception as exc:  # never crash the worker
        log.exception("investigation analysis crashed", extra={"analysis": str(analysis_id)})
        error = f"internal error: {type(exc).__name__}"

    async with get_sessionmaker()() as db:
        job = await db.get(InvestigationAnalysis, analysis_id)
        assert job is not None
        job.finished_at, job.lease_expires_at = utcnow(), None
        job.invocation_id = invocation_id
        if output is not None:
            job.status, job.output = "succeeded", output
            db.add(
                InvestigationEntry(
                    id=uuid.uuid4(),
                    investigation_id=job.investigation_id,
                    author_id=None,
                    kind="ai_analysis" if kind == "analysis" else "copilot_answer",
                    body=body,
                    data={**output, "analysis_id": str(job.id), "requested_by": str(requested_by)},
                )
            )
            inv = await db.get(Investigation, job.investigation_id)
            if inv is not None:
                inv.updated_at = utcnow()
                if kind == "analysis":
                    from vexora.soc_operations.investigations.ai_verdict import apply

                    await apply(db, inv, output)
        else:
            job.status, job.error = "failed", error
        await db.commit()
    log.info(
        "investigation analysis",
        extra={
            "investigation": number,
            "kind": kind,
            "status": "succeeded" if output else "failed",
        },
    )
    return "succeeded" if output else "failed"


class _NoEvidence(Exception):
    pass
