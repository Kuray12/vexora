"""Threat-informed ATT&CK coverage.

For the techniques used by actors in scope (as published by the TI source), what
VEXORA can show: approved Sigma rules in the library tagged with the technique,
and alerts from the SIEM tagged with it in the window. A "gap" means neither
exists; the SIEM's own rule set may still detect it (VEXORA cannot read it).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import and_, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection.models import DetectionRule
from vexora.threat_intelligence.threat_intel.models import ActorRelation, AttackTechnique

TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]


def parent(t: str) -> str:
    return t.split(".", 1)[0]


async def _actor_techniques(
    db: AsyncSession, scope: str, target: str | None
) -> tuple[dict[str, int], int]:
    """technique -> number of in-scope actors using it; plus the number of actors in scope."""
    rel = ActorRelation
    actors = select(rel.connector_id, rel.actor_ref).distinct()
    if scope == "sighted":
        from vexora.threat_intelligence.threat_intel.actors_router import sightings_subquery

        s = sightings_subquery()
        actors = select(s.c.cid.label("connector_id"), s.c.ref.label("actor_ref"))
    elif scope == "target":
        actors = (
            select(rel.connector_id, rel.actor_ref)
            .where(rel.rel == "targets", rel.value == target)
            .distinct()
        )
    else:
        actors = actors.where(rel.target_kind == "technique")
    a = actors.subquery()
    n_actors = int(await db.scalar(select(func.count()).select_from(a)) or 0)
    rows = (
        await db.execute(
            select(
                rel.value, func.count(func.distinct(func.concat(rel.connector_id, rel.actor_ref)))
            )
            .join(a, and_(a.c.connector_id == rel.connector_id, a.c.actor_ref == rel.actor_ref))
            .where(rel.target_kind == "technique")
            .group_by(rel.value)
        )
    ).all()
    return {t: int(n) for t, n in rows}, n_actors


async def _rule_techniques(db: AsyncSession) -> dict[str, dict[str, int]]:
    t = func.jsonb_array_elements_text(DetectionRule.techniques).table_valued("value").alias("t")
    rows = (
        await db.execute(
            select(t.c.value, DetectionRule.status, func.count())
            .select_from(DetectionRule)
            .join(t, true())
            .where(DetectionRule.status != "deprecated")
            .group_by(t.c.value, DetectionRule.status)
        )
    ).all()
    out: dict[str, dict[str, int]] = {}
    for tech, status, n in rows:
        out.setdefault(tech, {})[status] = int(n)
    from vexora.threat_intelligence.detection.models import SigmaLibraryRule as L

    lt = func.jsonb_array_elements_text(L.techniques).table_valued("value").alias("lt")
    lib = (
        await db.execute(
            select(lt.c.value, func.count())
            .select_from(L)
            .join(lt, true())
            .where(L.enabled.is_(True), L.removed_upstream.is_(False))
            .group_by(lt.c.value)
        )
    ).all()
    for tech, n in lib:
        out.setdefault(tech, {})["approved"] = out.get(tech, {}).get("approved", 0) + int(n)
    from vexora.threat_intelligence.detection.models import AnalyticRule

    for techniques in (
        await db.scalars(select(AnalyticRule.techniques).where(AnalyticRule.enabled.is_(True)))
    ).all():
        for tech in techniques:
            out.setdefault(tech, {})["approved"] = out.get(tech, {}).get("approved", 0) + 1
    return out


async def _alert_techniques(db: AsyncSession, days: int) -> dict[str, int]:
    t = func.jsonb_array_elements_text(Alert.mitre_techniques).table_valued("value").alias("t")
    rows = (
        await db.execute(
            select(t.c.value, func.count())
            .select_from(Alert)
            .join(t, true())
            .where(Alert.event_time >= utcnow() - timedelta(days=days))
            .group_by(t.c.value)
        )
    ).all()
    return {str(k).upper(): int(n) for k, n in rows}


async def build(
    db: AsyncSession, *, days: int, scope: str, target: str | None, with_ti: bool
) -> dict[str, Any]:
    actor_tech, n_actors = (await _actor_techniques(db, scope, target)) if with_ti else ({}, 0)
    rules = await _rule_techniques(db)
    alerts = await _alert_techniques(db, days)
    # Scope "all" without TI data falls back to what the library and the SIEM show.
    in_scope = set(actor_tech) if actor_tech or scope != "all" else set(rules) | set(alerts)
    catalog = {
        r.technique_id: r
        for r in (
            await db.scalars(
                select(AttackTechnique).where(
                    AttackTechnique.technique_id.in_(in_scope | {parent(t) for t in in_scope})
                )
            )
        ).all()
    }

    def rule_cov(t: str) -> tuple[int, int, bool]:
        exact = rules.get(t, {})
        par = rules.get(parent(t), {}) if parent(t) != t else {}
        approved = exact.get("approved", 0) + par.get("approved", 0)
        pending = (
            exact.get("draft", 0)
            + exact.get("review", 0)
            + par.get("draft", 0)
            + par.get("review", 0)
        )
        return approved, pending, bool(par.get("approved")) and not exact.get("approved")

    def observed(t: str) -> int:
        n = alerts.get(t, 0)
        if "." not in t:  # a parent technique is observed through its sub-techniques too
            n += sum(v for k, v in alerts.items() if k.startswith(t + "."))
        return n

    rows = []
    for t in sorted(in_scope):
        approved, pending, via_parent = rule_cov(t)
        seen = observed(t)
        cat = catalog.get(t) or catalog.get(parent(t))
        name = catalog[t].name if t in catalog and catalog[t].name != t else None
        status = "rule" if approved else ("observed" if seen else "gap")
        rows.append(
            {
                "technique": t,
                "name": name,
                "tactics": [x for x in TACTIC_ORDER if cat and x in (cat.tactics or [])],
                "actors": actor_tech.get(t, 0),
                "approved_rules": approved,
                "rule_via_parent": via_parent,
                "pending_rules": pending,
                "alerts": seen,
                "status": status,
            }
        )
    rows.sort(key=lambda r: (-r["actors"], r["status"] != "gap", r["technique"]))
    summary = {
        "in_scope": len(rows),
        "rule": sum(1 for r in rows if r["status"] == "rule"),
        "observed": sum(1 for r in rows if r["status"] == "observed"),
        "gap": sum(1 for r in rows if r["status"] == "gap"),
        "actors_in_scope": n_actors,
    }
    return {
        "scope": scope,
        "target": target,
        "days": days,
        "threat_informed": bool(actor_tech),
        "summary": summary,
        "techniques": rows,
        "tactics": TACTIC_ORDER,
    }
