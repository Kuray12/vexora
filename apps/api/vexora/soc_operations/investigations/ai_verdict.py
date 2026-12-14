"""AI verdict on a case: when an AI analysis finishes, the case can be concluded "by AI".

The analyst stays in charge: an AI conclusion is marked ``verdict_source = "ai"``, the case
page asks the analyst to confirm or change it, and an analyst's own verdict is never replaced.
Linked alerts are not closed by the AI. Inconclusive or low-confidence results leave the case
open with a note. Controlled by the Auto Triage setting ``ai_conclude``.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.db.base import utcnow

VERDICTS = ("true_positive", "false_positive", "benign")
ACTOR = Actor(user_id=None, label="ai-verdict")


async def apply(db: AsyncSession, inv: Any, output: dict[str, Any]) -> str:
    """Returns what happened: concluded | kept_open | skipped."""
    from vexora.core.audit import service as audit
    from vexora.soc_operations.investigations.models import InvestigationEntry
    from vexora.soc_operations.triage.settings import load

    verdict = output.get("verdict")
    report = output.get("report") or {}
    confidence = str(output.get("confidence") or report.get("confidence") or "low")
    mode = (await load(db)).get("ai_conclude", "confident")
    if not verdict or inv.status not in ("open", "in_progress"):
        return "skipped"
    if inv.verdict and inv.verdict_source != "ai":
        return "skipped"  # an analyst already decided
    sure = mode == "always" or (mode == "confident" and confidence in ("medium", "high"))
    if mode == "off" or verdict not in VERDICTS or not sure:
        if inv.status == "open":
            inv.status = "in_progress"  # analysed, but the analyst has to decide
        reason = (
            "AI could not decide (inconclusive)"
            if verdict == "inconclusive"
            else f"AI suggests {verdict.replace('_', ' ')} with {confidence} confidence"
        )
        db.add(
            InvestigationEntry(
                id=uuid.uuid4(),
                investigation_id=inv.id,
                created_at=utcnow(),
                author_id=None,
                kind="note",
                body=f"{reason}: awaiting an analyst verdict.",
                data={"by": "ai", "verdict": verdict, "confidence": confidence},
            )
        )
        return "kept_open"
    rationale = str(output.get("verdict_rationale") or output.get("summary") or "")[:4000]
    inv.status, inv.verdict, inv.verdict_source = "concluded", verdict, "ai"
    inv.conclusion, inv.concluded_at, inv.updated_at = f"[AI] {rationale}", utcnow(), utcnow()
    db.add(
        InvestigationEntry(
            id=uuid.uuid4(),
            investigation_id=inv.id,
            created_at=utcnow(),
            author_id=None,
            kind="conclusion",
            body=inv.conclusion,
            data={"verdict": verdict, "by": "ai", "confidence": confidence, "alerts_updated": 0},
        )
    )
    audit.record(
        db,
        category="investigations",
        action="investigation.ai_conclude",
        actor=ACTOR,
        resource_type="investigation",
        resource_id=inv.id,
        details={"verdict": verdict, "confidence": confidence},
    )
    from vexora.integrations.notify import service as notify

    await notify.safe(notify.case_verdict(db, inv, "ai", output))
    return "concluded"
