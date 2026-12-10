"""Auto-ticket: open (or extend) an incident when AI triage concludes "needs investigation".

Off by default. Deduplicated: alerts on an asset that already has an open incident created in
the last 24 hours are linked to it instead of opening another one. Every incident it opens is
attributed to "auto-triage" in the incident log and the audit trail.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.db.base import utcnow

ACTOR = Actor(user_id=None, label="auto-triage")
SEV = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CATEGORY = {
    "malware": "malware",
    "authentication": "account_compromise",
    "lateral_movement": "unauthorized_access",
    "exfiltration": "data_exfiltration",
    "network": "unauthorized_access",
    "phishing": "phishing",
    "vulnerability": "vulnerability_exploitation",
}


def _wanted(mode: str, out: dict[str, Any]) -> bool:
    if mode == "off" or out.get("assessment") != "needs_investigation":
        return False
    if mode == "needs_investigation":
        return True
    ai = out.get("ai_assessment") or {}
    return (
        ai.get("verdict") in ("likely_malicious", "suspicious") and ai.get("confidence") == "high"
    )


async def maybe_open(db: AsyncSession, run_id: uuid.UUID, out: dict[str, Any]) -> uuid.UUID | None:
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents import service as incidents
    from vexora.soc_operations.incidents.models import Incident, IncidentLink
    from vexora.soc_operations.triage.settings import load

    cfg = await load(db)
    if not _wanted(cfg["auto_ticket"], out):
        return None
    alerts = list(
        (await db.scalars(select(Alert).where(Alert.orchestration_run_id == run_id))).all()
    )
    alerts = [a for a in alerts if SEV.get(a.severity, 0) >= SEV[cfg["auto_ticket_min_severity"]]]
    if not alerts:
        return None
    top = max(alerts, key=lambda a: SEV.get(a.severity, 0))
    if top.asset:
        existing = await db.scalar(
            select(Incident)
            .join(IncidentLink, IncidentLink.incident_id == Incident.id)
            .join(Alert, Alert.id == IncidentLink.ref_id)
            .where(
                IncidentLink.kind == "alert",
                Alert.asset == top.asset,
                Incident.status != "closed",
                Incident.created_at >= utcnow() - timedelta(hours=24),
            )
            .order_by(Incident.created_at.desc())
            .limit(1)
        )
        if existing is not None:
            await incidents._link(db, ACTOR, existing, [], alerts)
            await db.commit()
            return existing.id
    inc = await incidents.create(
        db,
        ACTOR,
        title=f"[Auto-triage] {top.title}" + (f" on {top.asset}" if top.asset else ""),
        summary=(
            out.get("summary")
            or "Opened automatically: AI triage concluded the alert needs investigation."
        )[:4000],
        severity=None,
        priority=None,
        category=CATEGORY.get(top.category, "other"),
        investigation_ids=[],
        alert_ids=[a.id for a in alerts],
    )
    return inc.id
