"""Pattern matching for the triage pipeline (pure, used at ingest and for previews).

Safety rules:
- a pattern needs a rule ID or a title fragment (never "everything from host X");
- false-positive patterns never close critical alerts (those always go to the AI triage);
- expired or disabled patterns do nothing.
"""

from __future__ import annotations

import fnmatch
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.soc_operations.triage.models import TriagePattern


def validate(criteria: dict[str, Any]) -> list[str]:
    c = {k: str(v).strip() for k, v in criteria.items() if v not in (None, "")}
    problems = []
    if not (c.get("rule_id") or c.get("title_contains")):
        problems.append("a pattern needs a rule ID or a title fragment")
    if c.get("title_contains") and len(c["title_contains"]) < 4:
        problems.append("the title fragment must be at least 4 characters")
    return problems


def matches(criteria: dict[str, Any], alert: dict[str, Any]) -> bool:
    c = {k: str(v).strip() for k, v in criteria.items() if v not in (None, "")}
    if not c:
        return False
    if c.get("rule_id") and str(alert.get("rule_id") or "") != c["rule_id"]:
        return False
    if c.get("source_vendor") and (alert.get("source_vendor") or "").lower() != (
        c["source_vendor"].lower()
    ):
        return False
    if (
        c.get("title_contains")
        and c["title_contains"].lower() not in (alert.get("title") or "").lower()
    ):
        return False
    if c.get("asset") and not fnmatch.fnmatch(
        (alert.get("asset") or "").lower(), c["asset"].lower()
    ):
        return False
    if c.get("entity"):
        values = {str(e.get("value", "")).lower() for e in alert.get("entities") or []}
        if c["entity"].lower() not in values:
            return False
    return True


def decide(
    patterns: list[TriagePattern], alert: dict[str, Any], now: datetime | None = None
) -> TriagePattern | None:
    """The first applicable pattern: true positives win over false positives."""
    now = now or utcnow()
    live = [p for p in patterns if p.enabled and (p.expires_at is None or p.expires_at > now)]
    for verdict in ("true_positive", "false_positive"):
        for p in live:
            if p.verdict != verdict or not matches(p.criteria, alert):
                continue
            if verdict == "false_positive" and alert.get("severity") == "critical":
                continue
            return p
    return None


async def active(db: AsyncSession) -> list[TriagePattern]:
    rows = (await db.scalars(select(TriagePattern).where(TriagePattern.enabled.is_(True)))).all()
    return list(rows)
