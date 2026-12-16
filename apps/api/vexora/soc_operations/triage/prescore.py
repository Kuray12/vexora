"""Risk pre-score: an explainable 0-100 score computed at ingest, before any AI.

Not machine learning: a transparent sum of signals, each listed as a reason, so an analyst
can see why an alert ranks high. Computed per page of alerts with a few set-based queries.

Signals:
* severity from the source (base),
* rarity of this rule on this asset in the last 7 days (first time = much more interesting),
* entities matching threat intelligence indicators,
* high-risk ATT&CK tactics (credential access, lateral movement, exfiltration, impact, C2),
* volume: very noisy rule/asset combinations are scored down,
* the asset's business criticality from the asset inventory (critical +20, high +10, low -5).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow

BASE = {"critical": 60, "high": 45, "medium": 30, "low": 15, "informational": 5}
RISKY_TACTICS = {
    "credential access",
    "lateral movement",
    "exfiltration",
    "impact",
    "command and control",
    "privilege escalation",
}


async def batch(db: AsyncSession, alerts: list[dict[str, Any]]) -> list[tuple[int, list[str]]]:
    from vexora.soc_operations.alerts.models import Alert
    from vexora.threat_intelligence.threat_intel.adapters import normalize
    from vexora.threat_intelligence.threat_intel.models import Indicator

    if not alerts:
        return []
    since = utcnow() - timedelta(days=7)
    pairs = {
        (a.get("rule_id"), a.get("asset")) for a in alerts if a.get("rule_id") and a.get("asset")
    }
    seen: dict[tuple[str, str], int] = {}
    if pairs:
        rows = (
            await db.execute(
                select(Alert.rule_id, Alert.asset, func.count())
                .where(
                    Alert.event_time >= since, tuple_(Alert.rule_id, Alert.asset).in_(list(pairs))
                )
                .group_by(Alert.rule_id, Alert.asset)
            )
        ).all()
        seen = {(r, a): int(n) for r, a, n in rows}
    keys: dict[tuple[str, str], str] = {}
    for a in alerts:
        for e in a.get("entities") or []:
            n = normalize(str(e.get("type")), e.get("value"))
            if n:
                keys[(n[0], n[1])] = n[2]
    hits: set[tuple[str, str]] = set()
    if keys:
        conds = [and_(Indicator.type == t, Indicator.key == k) for t, k in list(keys)[:500]]
        hits = {
            (t, k)
            for t, k in (
                await db.execute(
                    select(Indicator.type, Indicator.key).where(or_(*conds)).distinct()
                )
            ).all()
        }
    from vexora.soc_operations.assets import service as assets

    inventory = await assets.match(db, list({str(a["asset"]) for a in alerts if a.get("asset")}))
    out: list[tuple[int, list[str]]] = []
    for a in alerts:
        sev = str(a.get("severity") or "medium")
        score, why = BASE.get(sev, 30), [f"{sev} severity"]
        pair = (a.get("rule_id"), a.get("asset"))
        if pair[0] and pair[1]:
            n = seen.get(pair, 0)
            if n == 0:
                score += 20
                why.append("first time this rule fired on this asset in 7 days")
            elif n < 5:
                score += 10
                why.append(f"rare on this asset ({n} times in 7 days)")
            elif n > 500:
                score -= 15
                why.append(f"very frequent on this asset ({n} times in 7 days)")
        matched = []
        for e in a.get("entities") or []:
            nn = normalize(str(e.get("type")), e.get("value"))
            if nn and (nn[0], nn[1]) in hits:
                matched.append(nn[2])
        if matched:
            score += 25
            why.append("threat intelligence match: " + ", ".join(sorted(set(matched))[:3]))
        tactics = {str(t).lower() for t in a.get("mitre_tactics") or []} & RISKY_TACTICS
        if tactics:
            score += 10
            why.append("high-risk tactic: " + ", ".join(sorted(tactics)))
        pts, reason = assets.criticality_reason(inventory.get(str(a.get("asset") or "")))
        if reason:
            score += pts
            why.append(reason)
        out.append((max(0, min(100, score)), why))
    return out
