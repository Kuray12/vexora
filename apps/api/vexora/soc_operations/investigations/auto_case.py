"""Case management: every alert that is being or has been investigated belongs to a case.

A case is an Investigation. Cases open automatically when
* AI triage concludes an alert needs investigation (origin "ai"),
* the AI investigation of an alert finishes: its report is attached to the case (origin "ai"),
* an analyst sets an alert to "investigating" (origin "analyst").

Deduplicated: an alert already in an open case is not added again, and alerts on an asset that
has an open case opened in the last 24 hours join that case. Switched off with the Auto Triage
setting ``auto_case``.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict
from vexora.db.base import utcnow

log = logging.getLogger("vexora.cases")
OPEN = ("open", "in_progress")
AUTO = Actor(user_id=None, label="case-automation", permissions=frozenset({"alerts.update"}))


async def enabled(db: AsyncSession) -> bool:
    from vexora.soc_operations.triage.settings import load

    return bool((await load(db)).get("auto_case", True))


def _reopen(db: AsyncSession, case: Any, n: int) -> None:
    """New evidence after an AI conclusion: back to in progress; the AI concludes again."""
    from vexora.soc_operations.investigations.models import InvestigationEntry

    case.status, case.verdict, case.verdict_source = "in_progress", None, None
    case.conclusion, case.concluded_at, case.updated_at = None, None, utcnow()
    db.add(
        InvestigationEntry(
            id=uuid.uuid4(),
            investigation_id=case.id,
            created_at=utcnow(),
            author_id=None,
            kind="status_change",
            body=f"Reopened automatically: {n} new related alert(s) arrived after the AI "
            "conclusion. The AI will conclude again with the new evidence.",
            data={"from": "concluded", "to": "in_progress", "by": "ai"},
        )
    )


async def ensure_case(
    db: AsyncSession,
    alert_ids: list[uuid.UUID],
    *,
    origin: str,
    reason: str,
    analysis: dict[str, Any] | None = None,
    run_id: uuid.UUID | None = None,
    actor: Actor | None = None,
) -> uuid.UUID | None:
    """Put the alerts in a case (existing or new); attach an AI report once. Returns the case id."""
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.investigations import service as cases
    from vexora.soc_operations.investigations.models import (
        Investigation,
        InvestigationAlert,
        InvestigationEntry,
    )

    if not alert_ids or not await enabled(db):
        return None
    alerts = list((await db.scalars(select(Alert).where(Alert.id.in_(alert_ids)))).all())
    if not alerts:
        return None
    act = actor or AUTO
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    top = min(alerts, key=lambda a: sev_rank.get(a.severity, 9))
    # A case the AI concluded on its own (no analyst decision yet) is still the same case: new
    # related alerts reopen it instead of starting a duplicate. Analyst decisions are final.
    live = or_(
        Investigation.status.in_(OPEN),
        and_(Investigation.status == "concluded", Investigation.verdict_source == "ai"),
    )
    case = await db.scalar(
        select(Investigation)
        .join(InvestigationAlert, InvestigationAlert.investigation_id == Investigation.id)
        .where(InvestigationAlert.alert_id.in_([a.id for a in alerts]), live)
        .order_by(Investigation.created_at.desc())
        .limit(1)
    )
    if case is None and top.asset:
        case = await db.scalar(
            select(Investigation)
            .join(InvestigationAlert, InvestigationAlert.investigation_id == Investigation.id)
            .join(Alert, Alert.id == InvestigationAlert.alert_id)
            .where(
                Alert.asset == top.asset,
                live,
                Investigation.created_at >= utcnow() - timedelta(hours=24),
            )
            .order_by(Investigation.created_at.desc())
            .limit(1)
        )
    if case is None:
        case = await cases.create(
            db,
            act,
            title=(f"{top.title} on {top.asset}" if top.asset else top.title)[:300],
            description=reason,
            alert_ids=[a.id for a in alerts],
            severity=None,
        )
        case.origin = origin
        await db.commit()
    else:
        new = {a.id for a in alerts} - set(
            (
                await db.scalars(
                    select(InvestigationAlert.alert_id).where(
                        InvestigationAlert.investigation_id == case.id
                    )
                )
            ).all()
        )
        if case.status == "concluded" and new:
            _reopen(db, case, len(new))
        try:
            await cases.add_alerts(db, act, case, [a.id for a in alerts])
        except Conflict:  # case is full: keep the existing alerts, still attach the report
            await db.rollback()
    if analysis and analysis.get("summary"):
        key = str(run_id) if run_id else None
        seen = (
            await db.scalar(
                select(InvestigationEntry.id).where(
                    InvestigationEntry.investigation_id == case.id,
                    InvestigationEntry.kind == "ai_analysis",
                    InvestigationEntry.data["orchestration_run_id"].astext == key,
                )
            )
            if key
            else None
        )
        if not seen:
            db.add(
                InvestigationEntry(
                    id=uuid.uuid4(),
                    investigation_id=case.id,
                    created_at=utcnow(),
                    author_id=None,
                    kind="ai_analysis",
                    body=str(analysis.get("summary"))[:4000],
                    data={**analysis, "orchestration_run_id": key, "source": "orchestration"},
                )
            )
            from vexora.soc_operations.investigations.ai_verdict import apply

            await apply(db, case, analysis)
            await db.commit()
    return case.id


async def ensure_cases_per_asset(
    db: AsyncSession,
    alert_ids: list[uuid.UUID],
    *,
    origin: str,
    reason: str,
    actor: Actor | None = None,
) -> list[uuid.UUID]:
    """Analyst bulk "investigating": apply the single-alert rule to each alert, not one
    ``ensure_case`` over the whole selection.

    One call over unrelated alerts would pull all of them into whichever case holds any one
    of them (and reopen an AI-concluded case with its verdict cleared), so changing a case's
    membership would need only alerts.update. Here an alert already in a live case stays
    where it is, and the others are grouped by asset: alerts of one asset join that asset's
    recent case or open a new one together; alerts without an asset open one new case.
    """
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.investigations.models import Investigation, InvestigationAlert

    if not alert_ids or not await enabled(db):
        return []
    live = or_(
        Investigation.status.in_(OPEN),
        and_(Investigation.status == "concluded", Investigation.verdict_source == "ai"),
    )
    cased = set(
        (
            await db.scalars(
                select(InvestigationAlert.alert_id)
                .join(Investigation, Investigation.id == InvestigationAlert.investigation_id)
                .where(InvestigationAlert.alert_id.in_(alert_ids), live)
            )
        ).all()
    )
    groups: dict[str | None, list[uuid.UUID]] = {}
    for aid, asset in (
        await db.execute(select(Alert.id, Alert.asset).where(Alert.id.in_(alert_ids)))
    ).all():
        if aid not in cased:
            groups.setdefault(asset, []).append(aid)
    out = []
    for ids in groups.values():
        cid = await ensure_case(db, ids, origin=origin, reason=reason, actor=actor)
        if cid:
            out.append(cid)
    return out


async def from_run(
    db: AsyncSession, run_id: uuid.UUID, agent_key: str, output: dict[str, Any]
) -> None:
    """After an orchestration step: triage that needs investigation, or a finished investigation."""
    from vexora.soc_operations.alerts.models import Alert

    if agent_key == "triage_analyst" and output.get("assessment") != "needs_investigation":
        return
    if agent_key not in ("triage_analyst", "investigation_analyst"):
        return
    ids = list(
        (await db.scalars(select(Alert.id).where(Alert.orchestration_run_id == run_id))).all()
    )
    await ensure_case(
        db,
        ids,
        origin="ai",
        reason="Opened automatically: AI triage concluded the alert needs investigation."
        if agent_key == "triage_analyst"
        else "Opened automatically from the AI investigation of this alert.",
        analysis=output if agent_key == "investigation_analyst" else None,
        run_id=run_id,
    )


async def backfill(db: AsyncSession, days: int) -> dict[str, int]:
    """Put alerts investigated in the last ``days`` (AI or analyst) into cases."""
    from vexora.ai_intelligence.orchestration.models import OrchestrationStep
    from vexora.soc_operations.alerts.models import Alert

    since = utcnow() - timedelta(days=days)
    steps = (
        await db.execute(
            select(OrchestrationStep.run_id, OrchestrationStep.output)
            .where(
                OrchestrationStep.agent_key == "investigation_analyst",
                OrchestrationStep.status == "succeeded",
                OrchestrationStep.finished_at >= since,
            )
            .order_by(OrchestrationStep.finished_at)
            .limit(2000)
        )
    ).all()
    before = await _count(db)
    for run_id, output in steps:
        await from_run(db, run_id, "investigation_analyst", output or {})
    pending = (
        await db.scalars(
            select(Alert.id)
            .where(Alert.status == "investigating", Alert.status_updated_at >= since)
            .order_by(Alert.status_updated_at)
            .limit(2000)
        )
    ).all()
    for aid in pending:
        await ensure_case(
            db, [aid], origin="analyst", reason="Alert set to investigating by an analyst."
        )
    return {
        "investigations_scanned": len(steps),
        "alerts_scanned": len(pending),
        "cases_created": await _count(db) - before,
    }


async def _count(db: AsyncSession) -> int:
    from sqlalchemy import func

    from vexora.soc_operations.investigations.models import Investigation

    return int(await db.scalar(select(func.count()).select_from(Investigation)) or 0)
