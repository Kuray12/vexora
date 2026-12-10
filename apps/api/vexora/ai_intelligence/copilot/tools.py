"""Read-only platform tools for the copilot (each bound to the permission of its module).

Every tool returns bounded, real data; none changes state or contacts external systems
(SIEM searches remain the separate, bounded ``siem.find_value`` tool).
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

from sqlalchemy import Text, cast, func, or_, select

from vexora.ai_intelligence.skills import tools as sk
from vexora.db.base import utcnow

SEVERITIES = ("critical", "high", "medium", "low", "informational")


def uid(v: Any, what: str = "ID") -> uuid.UUID:
    m = re.search(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", str(v or "")
    )
    if not m:
        raise sk.ToolError(f"expects an {what} (UUID)")
    return uuid.UUID(m.group(0))


def _iso(d: Any) -> str | None:
    return d.isoformat() if d else None


def _filters(text: str) -> dict[str, str]:
    """'severity=high status=new hours=48' → dict (also accepts bare severity/status words)."""
    out: dict[str, str] = {}
    for tok in (text or "").lower().replace(",", " ").split():
        k, _, v = tok.partition("=")
        if v:
            out[k] = v
        elif tok in SEVERITIES:
            out["severity"] = tok
        elif tok in ("new", "investigating", "triaged", "resolved", "false_positive", "closed"):
            out["status"] = tok
        elif tok.isdigit():
            out["hours"] = tok
    return out


# --------------------------------------------------------------------------- alerts


async def alert_get(ctx: sk.Context, alert_id: str) -> dict[str, Any]:
    """Everything VEXORA knows about one alert: fields, AI triage, TI, reputation, detections,
    related alerts, linked investigations/incidents and response actions."""
    from vexora.automation.response.models import ResponseAction
    from vexora.soc_operations.alerts import router as alerts_router
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents.models import IncidentLink
    from vexora.soc_operations.investigations.models import Investigation, InvestigationAlert

    aid = uid(alert_id, "alert ID")
    a = await ctx.db.get(Alert, aid)
    if a is None:
        raise sk.ToolError("no such alert")
    context = await alerts_router.alert_context(
        aid, ctx.db, SimpleNamespace(permissions=ctx.permissions)
    )  # type: ignore[arg-type]
    invs = (
        await ctx.db.execute(
            select(
                Investigation.number,
                Investigation.title,
                Investigation.status,
                Investigation.verdict,
            )
            .join(InvestigationAlert, InvestigationAlert.investigation_id == Investigation.id)
            .where(InvestigationAlert.alert_id == aid)
        )
    ).all()
    incs = (
        await ctx.db.scalars(
            select(IncidentLink.incident_id).where(
                IncidentLink.kind == "alert", IncidentLink.ref_id == aid
            )
        )
    ).all()
    acts = (
        await ctx.db.scalars(select(ResponseAction).where(ResponseAction.alert_id == aid))
    ).all()
    return {
        "id": str(a.id),
        "title": a.title,
        "severity": a.severity,
        "source_severity": a.source_severity,
        "status": a.status,
        "source": f"{a.source_vendor}/{a.source_product}",
        "rule_id": a.rule_id,
        "rule_groups": a.rule_groups[:10],
        "event_time": _iso(a.event_time),
        "category": a.category,
        "signals": a.signals,
        "mitre_techniques": a.mitre_techniques,
        "mitre_tactics": a.mitre_tactics,
        "entities": a.entities[:30],
        "asset": a.asset,
        "raw_excerpt": json.dumps(a.raw, default=str)[:2500],
        "context": context,
        "investigations": [
            {"ref": f"INV-{n:04d}", "title": t, "status": s, "verdict": v} for n, t, s, v in invs
        ],
        "incident_ids": [str(i) for i in incs],
        "response_actions": [
            {"action": x.capability, "target": x.target, "status": x.status} for x in acts
        ],
    }


async def alerts_list(ctx: sk.Context, filters: str = "") -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert

    f = _filters(filters)
    hours = sk._int(f.get("hours", 24), 1, 720, "hours")
    stmt = select(Alert).where(Alert.event_time >= utcnow() - timedelta(hours=hours))
    if f.get("severity") in SEVERITIES:
        stmt = stmt.where(Alert.severity == f["severity"])
    if f.get("status"):
        stmt = stmt.where(Alert.status == f["status"])
    if f.get("host"):
        stmt = stmt.where(Alert.asset.ilike(f"%{f['host']}%"))
    rows = (await ctx.db.scalars(stmt.order_by(Alert.event_time.desc()).limit(25))).all()
    return {
        "hours": hours,
        "filters": f,
        "shown": len(rows),
        "alerts": [
            {
                "id": str(a.id),
                "time": _iso(a.event_time),
                "severity": a.severity,
                "status": a.status,
                "title": a.title,
                "asset": a.asset,
                "rule_id": a.rule_id,
            }
            for a in rows
        ],
    }


# --------------------------------------------------------------------------- investigations


async def investigations_list(ctx: sk.Context, filters: str = "") -> dict[str, Any]:
    from vexora.soc_operations.investigations.models import Investigation

    f = _filters(filters)
    stmt = select(Investigation)
    if f.get("status"):
        stmt = stmt.where(Investigation.status == f["status"])
    rows = (await ctx.db.scalars(stmt.order_by(Investigation.updated_at.desc()).limit(20))).all()
    return {
        "investigations": [
            {
                "id": str(i.id),
                "ref": f"INV-{i.number:04d}",
                "title": i.title,
                "status": i.status,
                "severity": i.severity,
                "verdict": i.verdict,
                "updated_at": _iso(i.updated_at),
            }
            for i in rows
        ]
    }


async def investigation_get(ctx: sk.Context, investigation_id: str) -> dict[str, Any]:
    from vexora.soc_operations.investigations.models import (
        Investigation,
        InvestigationAlert,
        InvestigationAnalysis,
        InvestigationEntry,
    )

    v = await ctx.db.get(Investigation, uid(investigation_id, "investigation ID"))
    if v is None:
        raise sk.ToolError("no such investigation")
    n_alerts = await ctx.db.scalar(
        select(func.count())
        .select_from(InvestigationAlert)
        .where(InvestigationAlert.investigation_id == v.id)
    )
    analysis = await ctx.db.scalar(
        select(InvestigationAnalysis)
        .where(
            InvestigationAnalysis.investigation_id == v.id,
            InvestigationAnalysis.kind == "analysis",
            InvestigationAnalysis.status == "succeeded",
        )
        .order_by(InvestigationAnalysis.created_at.desc())
        .limit(1)
    )
    entries = (
        await ctx.db.scalars(
            select(InvestigationEntry)
            .where(InvestigationEntry.investigation_id == v.id)
            .order_by(InvestigationEntry.created_at.desc())
            .limit(10)
        )
    ).all()
    out = analysis.output if analysis and analysis.output else {}
    return {
        "ref": f"INV-{v.number:04d}",
        "title": v.title,
        "description": v.description,
        "status": v.status,
        "severity": v.severity,
        "verdict": v.verdict,
        "conclusion": v.conclusion,
        "alerts": int(n_alerts or 0),
        "latest_ai_analysis": {
            k: out.get(k)
            for k in ("assessment", "summary", "recommended_next_steps", "missing_evidence")
        }
        if out
        else None,
        "recent_activity": [
            {"kind": e.kind, "body": (e.body or "")[:300], "at": _iso(e.created_at)}
            for e in entries
        ],
    }


# --------------------------------------------------------------------------- timeline


async def timeline(ctx: sk.Context, of: str) -> dict[str, Any]:
    """Chronology around an alert or investigation ID, or an entity value (host, IP, user)."""
    from vexora.soc_operations.correlation import graph
    from vexora.soc_operations.correlation.models import Entity
    from vexora.soc_operations.investigations.models import Investigation

    kw: dict[str, Any] = {"investigation_id": None, "alert_id": None, "entity_id": None}
    try:
        ref = uid(of)
        if await ctx.db.get(Investigation, ref) is not None:
            if "investigation.read" not in ctx.permissions:
                raise sk.ToolError("viewing an investigation requires investigation.read")
            kw["investigation_id"] = ref
        else:
            kw["alert_id"] = ref
    except sk.ToolError as exc:
        if "investigation.read" in str(exc):
            raise
        ent = await ctx.db.scalar(
            select(Entity)
            .where(Entity.key == (of or "").strip().lower())
            .order_by(Entity.last_seen.desc())
            .limit(1)
        )
        if ent is None:
            raise sk.ToolError(f"no alert, investigation or entity '{of}'") from exc
        kw["entity_id"] = ent.id
    try:
        seed = await graph.resolve_seed(ctx.db, hours=24, **kw)
    except Exception as exc:  # NotFound / ValidationFailed
        raise sk.ToolError(str(exc)[:200]) from exc
    t = await graph.build_timeline(ctx.db, seed, include_analyst=True, limit=60)
    items = [
        {
            k: i.get(k)
            for k in (
                "kind",
                "time",
                "severity",
                "title",
                "asset",
                "action",
                "body",
                "mitre_techniques",
            )
            if i.get(k)
        }
        for i in t["items"]
    ]
    return {
        "seed": t["seed"],
        "window": t["window"],
        "events": items[:60],
        "truncated": t["truncated"] or len(items) > 60,
    }


# --------------------------------------------------------------------------- threat intel


async def ioc_search(ctx: sk.Context, query: str = "") -> dict[str, Any]:
    """Indicator catalogue: totals by type and source, or indicators whose value/threat contains
    the text."""
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.threat_intel.models import Indicator

    q = (query or "").strip()
    if not q:
        by_type = dict(
            (
                await ctx.db.execute(select(Indicator.type, func.count()).group_by(Indicator.type))
            ).all()
        )
        by_src = (
            await ctx.db.execute(
                select(Connector.name, func.count())
                .select_from(Indicator)
                .join(Connector, Connector.id == Indicator.connector_id)
                .group_by(Connector.name)
            )
        ).all()
        recent = (
            await ctx.db.scalars(select(Indicator).order_by(Indicator.imported_at.desc()).limit(10))
        ).all()
        return {
            "total": sum(by_type.values()),
            "by_type": by_type,
            "by_source": {n: c for n, c in by_src},
            "recently_imported": [
                {"type": i.type, "value": i.value, "threat": i.threat} for i in recent
            ],
        }
    like = f"%{q[:200]}%"
    rows = (
        await ctx.db.scalars(
            select(Indicator)
            .where(or_(Indicator.value.ilike(like), Indicator.threat.ilike(like)))
            .order_by(Indicator.last_seen.desc().nulls_last())
            .limit(20)
        )
    ).all()
    return {
        "query": q,
        "matches": [
            {
                "type": i.type,
                "value": i.value,
                "threat": i.threat,
                "confidence": i.confidence,
                "tags": i.tags[:6],
                "last_seen": _iso(i.last_seen),
            }
            for i in rows
        ],
    }


async def threat_actor(ctx: sk.Context, name: str = "") -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.models import (
        ActorRelation,
        AttackTechnique,
        ThreatActor,
    )

    n = (name or "").strip()
    if not n:
        total = await ctx.db.scalar(select(func.count()).select_from(ThreatActor))
        recent = (
            await ctx.db.scalars(
                select(ThreatActor).order_by(ThreatActor.last_seen.desc().nulls_last()).limit(15)
            )
        ).all()
        return {
            "total": int(total or 0),
            "recently_active": [
                {"name": a.name, "kind": a.kind, "last_seen": _iso(a.last_seen)} for a in recent
            ],
        }
    like = f"%{n[:200]}%"
    rows = (
        await ctx.db.scalars(
            select(ThreatActor)
            .where(or_(ThreatActor.name.ilike(like), cast(ThreatActor.aliases, Text).ilike(like)))
            .limit(5)
        )
    ).all()
    if not rows:
        return {"query": n, "found": 0, "note": "no actor with this name or alias in your TI"}
    out = []
    for a in rows:
        rels = (
            await ctx.db.execute(
                select(ActorRelation.rel, ActorRelation.target_kind, ActorRelation.value)
                .where(ActorRelation.actor_ref == a.source_ref)
                .limit(80)
            )
        ).all()
        techs = sorted({v for r, k, v in rels if r == "uses" and k == "technique"})
        names = (
            dict(
                (
                    await ctx.db.execute(
                        select(AttackTechnique.technique_id, AttackTechnique.name).where(
                            AttackTechnique.technique_id.in_(techs)
                        )
                    )
                ).all()
            )
            if techs
            else {}
        )
        out.append(
            {
                "name": a.name,
                "kind": a.kind,
                "aliases": a.aliases[:10],
                "description": (a.description or "")[:1200],
                "first_seen": _iso(a.first_seen),
                "last_seen": _iso(a.last_seen),
                "techniques": [f"{t} {names.get(t, '')}".strip() for t in techs[:30]],
                "targets": sorted({v for r, k, v in rels if r == "targets"})[:20],
                "uses_malware_tools": sorted(
                    {v for r, k, v in rels if r == "uses" and k != "technique"}
                )[:15],
            }
        )
    return {"query": n, "found": len(out), "actors": out}


# --------------------------------------------------------------------------- hunting


async def hunting_history(ctx: sk.Context) -> dict[str, Any]:
    from vexora.threat_intelligence.hunting.models import HuntRun, SavedHunt

    runs = (
        await ctx.db.scalars(select(HuntRun).order_by(HuntRun.created_at.desc()).limit(15))
    ).all()
    saved = (
        await ctx.db.scalars(select(SavedHunt).order_by(SavedHunt.created_at.desc()).limit(15))
    ).all()
    return {
        "recent_runs": [
            {
                "at": _iso(r.created_at),
                "siem": r.connector_name,
                "language": r.language,
                "query": r.query[:300],
                "status": r.status,
                "results": r.result_count,
                "error": r.error,
            }
            for r in runs
        ],
        "saved_hunts": [{"name": s.name, "query": s.query[:300], "hours": s.hours} for s in saved],
        "note": "to search the SIEM now, use siem.find_value",
    }


# --------------------------------------------------------------------------- vulnerabilities


async def vulns_overview(ctx: sk.Context) -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.models import CveIntel
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding as F

    active = F.status == "active"
    sev = dict(
        (
            await ctx.db.execute(
                select(F.severity, func.count()).where(active).group_by(F.severity)
            )
        ).all()
    )
    kev = await ctx.db.scalar(
        select(func.count(func.distinct(F.cve)))
        .join(CveIntel, CveIntel.cve == F.cve)
        .where(active, CveIntel.kev_date_added.is_not(None))
    )
    assets = (
        await ctx.db.execute(
            select(F.asset, func.count())
            .where(active)
            .group_by(F.asset)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    cves = (
        await ctx.db.execute(
            select(F.cve, func.count(), func.max(F.cvss_score))
            .where(active)
            .group_by(F.cve)
            .order_by(func.max(F.cvss_score).desc().nulls_last())
            .limit(10)
        )
    ).all()
    return {
        "active_findings": sum(sev.values()),
        "by_severity": sev,
        "known_exploited_cves": int(kev or 0),
        "top_assets": [{"host": a, "findings": n} for a, n in assets],
        "top_cves": [{"cve": c, "assets": n, "cvss": s} for c, n, s in cves],
        "note": "use vulns.asset for one host's prioritised list",
    }


# --------------------------------------------------------------------------- integrations


async def integrations_health(ctx: sk.Context) -> dict[str, Any]:
    from vexora.integrations.connectors.models import Connector

    rows = (await ctx.db.scalars(select(Connector).order_by(Connector.kind, Connector.name))).all()
    from vexora.ai_intelligence.llm.gateway import active_provider

    ai = await active_provider(ctx.db)
    stale = utcnow() - timedelta(hours=2)
    return {
        "connectors": [
            {
                "name": c.name,
                "kind": c.kind,
                "vendor": c.vendor,
                "enabled": c.enabled,
                "health": c.health,
                "validated": bool((c.last_test_result or {}).get("ok")),
                "last_success": _iso(c.last_success_at),
                "consecutive_failures": c.consecutive_failures,
                "last_error": (c.last_error or "")[:300] or None,
                "stale": bool(c.enabled and c.last_success_at and c.last_success_at < stale),
            }
            for c in rows
        ],
        "ai_provider": None
        if ai is None
        else {
            "name": ai.name,
            "kind": ai.kind,
            "model": ai.model,
            "validated": bool((ai.last_test_result or {}).get("ok")),
        },
    }


TOOLS: list[sk.Tool] = [
    sk.Tool(
        "alert.get",
        "Analyse one alert",
        "Everything about one alert by ID: fields, entities, MITRE, AI triage, TI matches, "
        "IP reputation, detections, related alerts, linked investigations, incidents and "
        "response actions. Use it to analyse a given alert.",
        "alerts.read",
        {"alert_id": "Alert ID"},
        alert_get,
    ),
    sk.Tool(
        "alerts.list",
        "List alerts",
        "Recent alerts, optionally filtered: e.g. 'severity=high status=new hours=48 host=web01'.",
        "alerts.read",
        {"filters": "Filters (optional)"},
        alerts_list,
    ),
    sk.Tool(
        "investigations.list",
        "List investigations",
        "Recently updated investigations, optionally 'status=open'.",
        "investigation.read",
        {"filters": "Filters (optional)"},
        investigations_list,
    ),
    sk.Tool(
        "investigation.get",
        "Investigation details",
        "One investigation by ID: verdict, conclusion, latest AI analysis, activity.",
        "investigation.read",
        {"investigation_id": "Investigation ID"},
        investigation_get,
    ),
    sk.Tool(
        "timeline",
        "Event timeline",
        "Chronology (±24 h) around an alert ID, investigation ID, or an entity value such as "
        "a host, IP or user.",
        "timeline.read",
        {"of": "Alert/investigation ID or entity"},
        timeline,
    ),
    sk.Tool(
        "ioc.search",
        "IOC intelligence",
        "Indicator catalogue totals by type and source, or indicators whose value or threat "
        "name contains the text (e.g. 'cobalt', 'emotet', a partial domain).",
        "threat_intel.read",
        {"query": "Text (optional)"},
        ioc_search,
    ),
    sk.Tool(
        "threat_actor",
        "Threat actor",
        "A threat actor or campaign by name or alias, with ATT&CK techniques, targets and "
        "tools; or recently active actors when no name is given.",
        "threat_intel.read",
        {"name": "Actor name (optional)"},
        threat_actor,
    ),
    sk.Tool(
        "hunting.history",
        "Threat hunting history",
        "Recent hunt runs (query, SIEM, results) and saved hunts.",
        "threat_hunting.execute",
        {},
        hunting_history,
    ),
    sk.Tool(
        "vulns.overview",
        "Vulnerability overview",
        "Active findings by severity, known-exploited CVEs, most affected assets and top CVEs.",
        "vulnerabilities.read",
        {},
        vulns_overview,
    ),
    sk.Tool(
        "integrations.health",
        "Integration health",
        "Health of every connector (SIEM, EDR, firewall, threat intel, storage) and the AI "
        "provider: enabled, validated, last success, failures, last error.",
        "integrations.read",
        {},
        integrations_health,
    ),
]
