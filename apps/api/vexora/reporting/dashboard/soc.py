"""SOC dashboard widgets, each computed from real data and gated by its module permission.

A widget is omitted when the reader lacks the permission. A widget whose data source is
absent says so (``available: false`` with a reason) instead of showing zeros.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow

KIND_LABEL = {
    "siem": "SIEM",
    "edr": "EDR / XDR",
    "network": "Network security",
    "identity": "Identity",
    "threat_intel": "Threat intelligence",
    "storage": "Storage",
}


RETENTION_DAYS = 90  # alerts and activity are kept this long; ranges cannot reach further back


@dataclass(frozen=True)
class Range:
    """The dashboard's time window. Activity widgets count inside it; state widgets ignore it."""

    start: datetime
    end: datetime
    label: str  # "24 hours", "7 days", "30 days" or a custom "1 Nov - 20 Nov"

    @property
    def span(self) -> timedelta:
        return self.end - self.start

    @property
    def bucket(self) -> str:
        return "hour" if self.span <= timedelta(days=2) else "day"

    @property
    def previous(self) -> tuple[datetime, datetime] | None:
        """The equally long window just before, when it is still inside retention."""
        start = self.start - self.span
        if start < utcnow() - timedelta(days=RETENTION_DAYS + 1):
            return None
        return start, self.start

    def out(self) -> dict[str, Any]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "label": self.label,
            "bucket": self.bucket,
            "hours": round(self.span.total_seconds() / 3600, 1),
        }


def last(hours: float, label: str) -> Range:
    end = utcnow()
    return Range(end - timedelta(hours=hours), end, label)


async def _count(db: AsyncSession, stmt: Any) -> int:
    return int(await db.scalar(stmt) or 0)


async def alert_workflow(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert

    status = dict(
        (
            await db.execute(
                select(Alert.status, func.count())
                .where(Alert.event_time >= rng.start, Alert.event_time < rng.end)
                .group_by(Alert.status)
            )
        ).all()
    )
    new_open = await _count(
        db,
        select(func.count())
        .select_from(Alert)
        .where(Alert.status == "new", Alert.severity.in_(("critical", "high"))),
    )
    return {
        "by_status": {k: int(v) for k, v in status.items()},
        "open_high_or_critical": new_open,
    }


async def mitre(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert
    from vexora.threat_intelligence.threat_intel.models import AttackTechnique

    sub = (
        select(func.jsonb_array_elements_text(Alert.mitre_techniques).label("t"))
        .where(Alert.event_time >= rng.start, Alert.event_time < rng.end)
        .subquery()
    )
    rows = (
        await db.execute(
            select(sub.c.t, func.count()).group_by(sub.c.t).order_by(func.count().desc()).limit(8)
        )
    ).all()
    names = (
        dict(
            (
                await db.execute(
                    select(AttackTechnique.technique_id, AttackTechnique.name).where(
                        AttackTechnique.technique_id.in_([r[0] for r in rows])
                    )
                )
            ).all()
        )
        if rows
        else {}
    )
    # some TI sources store the ID as the technique name: show a name only when it is one
    return {
        "top": [
            {"id": t, "name": names.get(t) if names.get(t) != t else None, "alerts": int(n)}
            for t, n in rows
        ],
    }


async def investigations(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.soc_operations.investigations.models import Investigation as I

    open_ = await _count(
        db, select(func.count()).select_from(I).where(I.status.notin_(("concluded", "closed")))
    )
    concluded = await _count(
        db,
        select(func.count())
        .select_from(I)
        .where(I.concluded_at >= rng.start, I.concluded_at < rng.end),
    )
    verdicts = dict(
        (
            await db.execute(
                select(I.verdict, func.count())
                .where(
                    I.concluded_at >= rng.start, I.concluded_at < rng.end, I.verdict.is_not(None)
                )
                .group_by(I.verdict)
            )
        ).all()
    )
    return {
        "open": open_,
        "concluded": concluded,
        "verdicts": {str(k): int(v) for k, v in verdicts.items()},
    }


async def incidents(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.soc_operations.incidents.models import Incident

    open_ = Incident.status != "closed"
    by_p = dict(
        (
            await db.execute(
                select(Incident.priority, func.count()).where(open_).group_by(Incident.priority)
            )
        ).all()
    )
    unassigned = await _count(
        db, select(func.count()).select_from(Incident).where(open_, Incident.assignee_id.is_(None))
    )
    opened = await _count(
        db,
        select(func.count())
        .select_from(Incident)
        .where(Incident.created_at >= rng.start, Incident.created_at < rng.end),
    )
    closed = await _count(
        db,
        select(func.count())
        .select_from(Incident)
        .where(Incident.closed_at >= rng.start, Incident.closed_at < rng.end),
    )
    return {
        "open": int(sum(by_p.values())),
        "open_by_priority": {k: int(v) for k, v in sorted(by_p.items())},
        "unassigned": unassigned,
        "opened": opened,
        "closed": closed,
    }


async def ai_activity(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.ai_intelligence.llm.models import AIInvocation
    from vexora.ai_intelligence.orchestration.models import OrchestrationRun

    calls = dict(
        (
            await db.execute(
                select(AIInvocation.status, func.count())
                .where(AIInvocation.created_at >= rng.start, AIInvocation.created_at < rng.end)
                .group_by(AIInvocation.status)
            )
        ).all()
    )
    runs = dict(
        (
            await db.execute(
                select(OrchestrationRun.status, func.count())
                .where(
                    OrchestrationRun.created_at >= rng.start, OrchestrationRun.created_at < rng.end
                )
                .group_by(OrchestrationRun.status)
            )
        ).all()
    )
    from vexora.ai_intelligence.llm.gateway import active_provider

    provider = await active_provider(db)
    return {
        "provider": None
        if provider is None
        else {
            "name": provider.name,
            "model": provider.model,
            "validated": bool((provider.last_test_result or {}).get("ok")),
        },
        "ai_calls": {k: int(v) for k, v in calls.items()},
        "orchestration_runs": {k: int(v) for k, v in runs.items()},
    }


async def response(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.automation.response.models import Playbook, ResponseAction

    st = dict(
        (
            await db.execute(
                select(ResponseAction.status, func.count())
                .where(ResponseAction.status.in_(("requested", "approved", "executing")))
                .group_by(ResponseAction.status)
            )
        ).all()
    )
    done = dict(
        (
            await db.execute(
                select(ResponseAction.status, func.count())
                .where(
                    ResponseAction.finished_at >= rng.start, ResponseAction.finished_at < rng.end
                )
                .group_by(ResponseAction.status)
            )
        ).all()
    )
    books = await _count(
        db, select(func.count()).select_from(Playbook).where(Playbook.enabled.is_(True))
    )
    return {
        "awaiting_approval": int(st.get("requested", 0)),
        "ready_to_execute": int(st.get("approved", 0)),
        "executed": int(done.get("succeeded", 0)),
        "failed": int(done.get("failed", 0)),
        "playbooks_enabled": books,
    }


async def threat_intel(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.threat_intel.models import (
        CveIntel,
        Indicator,
        ThreatActor,
    )

    sources = await _count(
        db,
        select(func.count())
        .select_from(Connector)
        .where(Connector.kind == "threat_intel", Connector.enabled.is_(True)),
    )
    if not sources:
        return {"available": False, "reason": "No threat intelligence source is enabled"}
    return {
        "available": True,
        "sources": sources,
        "indicators": await _count(db, select(func.count()).select_from(Indicator)),
        "indicators_new": await _count(
            db,
            select(func.count())
            .select_from(Indicator)
            .where(Indicator.imported_at >= rng.start, Indicator.imported_at < rng.end),
        ),
        "threat_actors": await _count(db, select(func.count()).select_from(ThreatActor)),
        "kev_cves": await _count(
            db,
            select(func.count()).select_from(CveIntel).where(CveIntel.kev_date_added.is_not(None)),
        ),
    }


async def vulnerabilities(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.models import CveIntel
    from vexora.threat_intelligence.vulnerabilities.models import (
        VulnerabilityFinding as F,
    )

    active = F.status == "active"
    sev = dict(
        (
            await db.execute(select(F.severity, func.count()).where(active).group_by(F.severity))
        ).all()
    )
    if not sev:
        return {
            "available": False,
            "reason": "No vulnerability findings imported (needs a scanner-capable connector)",
        }
    kev = await _count(
        db,
        select(func.count(func.distinct(F.cve)))
        .join(CveIntel, CveIntel.cve == F.cve)
        .where(active, CveIntel.kev_date_added.is_not(None)),
    )
    assets = await _count(db, select(func.count(func.distinct(F.asset))).where(active))
    return {
        "available": True,
        "active": int(sum(sev.values())),
        "by_severity": {k: int(v) for k, v in sev.items()},
        "kev_cves": kev,
        "assets": assets,
    }


async def detection(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.threat_intelligence.detection.models import (
        AnalyticRule,
        DetectionHit,
        DetectionRule,
        SigmaLibraryRule,
    )

    return {
        "library_enabled": await _count(
            db,
            select(func.count())
            .select_from(SigmaLibraryRule)
            .where(SigmaLibraryRule.enabled.is_(True)),
        ),
        "custom_enabled": await _count(
            db,
            select(func.count()).select_from(DetectionRule).where(DetectionRule.enabled.is_(True)),
        ),
        "analytics_enabled": await _count(
            db,
            select(func.count())
            .select_from(AnalyticRule)
            .where(AnalyticRule.enabled.is_(True), AnalyticRule.kind != "noise"),
        ),
        "hits": await _count(
            db,
            select(func.count())
            .select_from(DetectionHit)
            .where(DetectionHit.created_at >= rng.start, DetectionHit.created_at < rng.end),
        ),
    }


async def integrations(db: AsyncSession, rng: Range) -> dict[str, Any]:
    """Current connector state (not windowed: health is what it is now)."""
    from vexora.integrations.connectors.models import Connector

    now = utcnow()
    rows = (await db.scalars(select(Connector).order_by(Connector.kind, Connector.name))).all()
    stale = now - timedelta(hours=2)
    return {
        "connectors": [
            {
                "name": c.name,
                "kind": c.kind,
                "kind_label": KIND_LABEL.get(c.kind, c.kind),
                "vendor": c.vendor,
                "enabled": c.enabled,
                "health": c.health,
                "last_success_at": c.last_success_at.isoformat() if c.last_success_at else None,
                "last_error": (c.last_error or "")[:300] or None,
                "stale": bool(
                    c.enabled
                    and c.last_success_at
                    and c.last_success_at < stale
                    and c.kind != "threat_intel"
                ),
            }
            for c in rows
        ]
    }


async def alert_trend(db: AsyncSession, rng: Range) -> dict[str, Any]:
    """Alerts per hour (ranges up to 2 days) or per day, by severity, plus the previous window."""
    from vexora.soc_operations.alerts.models import Alert

    step = timedelta(hours=1) if rng.bucket == "hour" else timedelta(days=1)
    trunc = func.date_trunc(rng.bucket, Alert.event_time)
    first = rng.start.replace(minute=0, second=0, microsecond=0)
    if rng.bucket == "day":
        first = first.replace(hour=0)
    rows = (
        await db.execute(
            select(trunc, Alert.severity, func.count())
            .where(Alert.event_time >= rng.start, Alert.event_time < rng.end)
            .group_by(trunc, Alert.severity)
        )
    ).all()
    buckets: dict[datetime, dict[str, int]] = {}
    t = first
    while t < rng.end and len(buckets) < 200:
        buckets[t] = {}
        t += step
    for b, sev, n in rows:
        buckets.setdefault(b, {})[sev] = int(n)
    total = sum(sum(v.values()) for v in buckets.values())
    prev = None
    if rng.previous:
        p0, p1 = rng.previous
        prev = await _count(
            db,
            select(func.count())
            .select_from(Alert)
            .where(Alert.event_time >= p0, Alert.event_time < p1),
        )
    return {
        "bucket": rng.bucket,
        "series": [
            {"t": k.isoformat(), "total": sum(v.values()), **v} for k, v in sorted(buckets.items())
        ],
        "total": total,
        "previous": prev,
    }


async def triage_funnel(db: AsyncSession, rng: Range) -> dict[str, Any]:
    """What happened to the alerts of the window."""
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents.models import IncidentLink
    from vexora.soc_operations.investigations.models import InvestigationAlert

    recent = and_(Alert.event_time >= rng.start, Alert.event_time < rng.end)
    base = select(func.count()).select_from(Alert).where(recent)
    return {
        "received": await _count(db, base),
        "ai_analysed": await _count(db, base.where(Alert.orchestration_run_id.is_not(None))),
        "handled": await _count(db, base.where(Alert.status != "new")),
        "investigated": await _count(
            db,
            select(func.count(func.distinct(InvestigationAlert.alert_id)))
            .join(Alert, Alert.id == InvestigationAlert.alert_id)
            .where(recent),
        ),
        "in_incidents": await _count(
            db,
            select(func.count(func.distinct(IncidentLink.ref_id)))
            .join(Alert, Alert.id == IncidentLink.ref_id)
            .where(IncidentLink.kind == "alert", recent),
        ),
    }


async def top_assets(db: AsyncSession, rng: Range) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert

    hi = func.count().filter(Alert.severity.in_(("critical", "high")))
    rows = (
        await db.execute(
            select(Alert.asset, func.count(), hi)
            .where(
                Alert.event_time >= rng.start, Alert.event_time < rng.end, Alert.asset.is_not(None)
            )
            .group_by(Alert.asset)
            .order_by(func.count().desc())
            .limit(8)
        )
    ).all()
    return {
        "assets": [{"host": a, "alerts": int(n), "high": int(h)} for a, n, h in rows],
    }


async def response_times(db: AsyncSession, rng: Range) -> dict[str, Any]:
    """Median detection-to-acknowledge / -contain (incidents of the window), oldest open ones."""
    from statistics import median

    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.incidents.service import metrics

    recent = (
        await db.scalars(
            select(Incident).where(Incident.created_at >= rng.start, Incident.created_at < rng.end)
        )
    ).all()

    def med(key: str) -> int | None:
        vals = [v for i in recent if (v := metrics(i)[key]) is not None]
        return int(median(vals)) if vals else None

    oldest = (
        await db.scalars(
            select(Incident)
            .where(Incident.status != "closed")
            .order_by(Incident.created_at)
            .limit(5)
        )
    ).all()
    return {
        "incidents": len(recent),
        "median_acknowledge_s": med("time_to_acknowledge"),
        "median_contain_s": med("time_to_contain"),
        "oldest_open": [
            {
                "id": str(i.id),
                "ref": f"INC-{i.number:04d}",
                "title": i.title,
                "priority": i.priority,
                "status": i.status,
                "assigned": i.assignee_id is not None,
                "opened": i.created_at.isoformat(),
            }
            for i in oldest
        ],
    }


WIDGETS: list[
    tuple[str, tuple[str, ...], Callable[[AsyncSession, Range], Awaitable[dict[str, Any]]]]
] = [
    ("alert_trend", ("alerts.read",), alert_trend),
    ("triage_funnel", ("alerts.read",), triage_funnel),
    ("top_assets", ("alerts.read",), top_assets),
    ("response_times", ("incidents.read",), response_times),
    ("alert_workflow", ("alerts.read",), alert_workflow),
    ("mitre", ("alerts.read",), mitre),
    ("investigations", ("investigation.read",), investigations),
    ("incidents", ("incidents.read",), incidents),
    ("ai", ("ai.read",), ai_activity),
    ("response", ("response.request", "response.approve", "response.execute"), response),
    ("threat_intel", ("threat_intel.read",), threat_intel),
    ("vulnerabilities", ("vulnerabilities.read",), vulnerabilities),
    ("detection", ("detection.read",), detection),
    ("integrations", ("integrations.read",), integrations),
]


async def build(db: AsyncSession, permissions: frozenset[str], rng: Range) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, any_of, fn in WIDGETS:
        if set(any_of) & permissions:
            out[key] = await fn(db, rng)
    return out
