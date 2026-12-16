"""SOC report section providers.

The SOC report always has the same nine sections, in this order. A section
whose module is not implemented renders an explicit ``Unavailable`` notice.
When a module ships, set ``implemented=True`` and register its builder in
``BUILDERS``; the report fills in with no template change.

A section the author lacks permission for is omitted with a notice. The
sections that were included are stored with the report, and a reader must
hold a permission of every included section to list or download it, so the
report never exceeds the reader's access rights.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import agents as agent_mod
from vexora.reporting.reports import collect
from vexora.reporting.reports.document import (
    Bars,
    CoverageItem,
    Kpi,
    KpiRow,
    Section,
    StackedSeries,
    Table,
    Unavailable,
)


@dataclass(frozen=True)
class SectionSpec:
    key: str
    title: str
    intro: str
    any_of: frozenset[str]  # reader needs at least one of these permissions
    implemented: bool
    how_to_enable: str | None
    prerequisites: tuple[str, ...]
    planned_contents: tuple[str, ...]
    requires_source: str | None = None  # e.g. "siem": needs a configured connector


SECTIONS: tuple[SectionSpec, ...] = (
    SectionSpec(
        "alerts",
        "Alerts",
        "Security alerts received from connected SIEM platforms.",
        frozenset({"alerts.read"}),
        True,
        "Integrations → SIEM Connectors, with AI triage",
        (
            "SIEM connector configured and synchronising",
            "Canonical event normalisation",
        ),
        (
            "Alert volume per day by severity and source SIEM",
            "Triage classifications (true/false positive assessments) with confidence",
            "Top detection rules, assets and identities",
            "Mean time to triage",
        ),
        requires_source="siem",
    ),
    SectionSpec(
        "cases",
        "Cases",
        "Case records with evidence, notes and assignments.",
        frozenset({"incidents.read"}),
        True,
        "Case Management (evidence storage optional)",
        ("Incident & case management module", "Evidence storage"),
        ("Cases opened and closed", "Case age and ownership", "Evidence attached per case"),
    ),
    SectionSpec(
        "incidents",
        "Incidents",
        "Confirmed or suspected security incidents and their lifecycle.",
        frozenset({"incidents.read"}),
        True,
        "Incidents",
        ("Alert ingestion from a SIEM", "Incident management module"),
        (
            "Incidents by severity and status (New → Closed)",
            "Escalations from L1 to L2",
            "Mean time to contain and resolve",
            "Incident list with MITRE ATT&CK techniques",
        ),
    ),
    SectionSpec(
        "investigations",
        "Investigations",
        "Evidence-backed AI-assisted investigations and their conclusions.",
        frozenset({"investigation.read"}),
        True,
        "Case Management with AI analysis",
        ("Alert ingestion from a SIEM", "An active AI provider"),
        (
            "Investigations started and concluded",
            "Conclusions with evidence references",
            "Insufficient-evidence outcomes",
            "Analyst review outcomes",
        ),
    ),
    SectionSpec(
        "attack_graph",
        "Attack Graph",
        "Entities and evidence-backed relationships reconstructed from events.",
        frozenset({"attack_graph.read"}),
        True,
        "Correlation engine (automatic)",
        ("Normalised events with entities", "Event correlation engine"),
        (
            "Graph snapshots per incident (observed vs correlated vs AI-inferred edges)",
            "Most connected entities",
            "Highlighted attack paths with evidence",
        ),
    ),
    SectionSpec(
        "vulnerabilities",
        "Vulnerabilities",
        "Vulnerability intelligence correlated with assets.",
        frozenset({"vulnerabilities.read"}),
        True,
        "Integrations → SIEM vulnerability detector or NVD / CISA KEV sources",
        ("Vulnerability data source (NVD, CISA KEV, EPSS or scanner)", "Asset inventory"),
        ("CVEs by CVSS severity and KEV status", "Exposed assets", "Remediation priorities"),
    ),
    SectionSpec(
        "execution_history",
        "Execution History",
        "AI SOC Orchestrator workflows, agent execution and scheduled operations.",
        frozenset({"ai.read"}),
        True,
        None,
        (),
        (),
    ),
    SectionSpec(
        "response_actions",
        "Response Actions",
        "Containment and remediation actions prepared, executed and verified.",
        frozenset({"response.request", "response.approve", "response.execute"}),
        True,
        "Integrations → EDR / XDR or Network Security",
        ("Approval-based SOAR module", "Approved EDR/firewall response integration"),
        (
            "Actions by type and target system",
            "Execution and verification results",
            "Failed and rolled-back actions",
        ),
    ),
    SectionSpec(
        "approvals",
        "Approvals",
        "Human approval decisions bound to exact response payloads.",
        frozenset({"response.approve"}),
        True,
        "Security Automation → Approvals",
        ("Approval workflow with payload binding",),
        (
            "Approval requests, decisions and expiry",
            "Approver identity and decision time",
            "Rejected requests with reasons",
        ),
    ),
)


async def _execution_history(
    db: AsyncSession, p: collect.Period
) -> tuple[list[Any], dict[str, Any]]:
    d = await collect.soc_operations(db, p)
    names = {a.key: a.name for a in agent_mod.AGENTS}
    status = dict(d["by_status"])
    steps_total = sum(sum(a["by"].values()) for a in d["agents"].values())
    succeeded = sum(a["by"]["succeeded"] for a in d["agents"].values())
    blocked = sum(a["by"]["blocked"] for a in d["agents"].values())

    agent_rows = []
    for key, a in sorted(d["agents"].items(), key=lambda kv: -sum(kv[1]["by"].values())):
        by = a["by"]
        agent_rows.append(
            [
                names.get(key, key),
                str(sum(by.values())),
                str(by["succeeded"]),
                str(by["blocked"]),
                str(by["failed"]),
                str(by["skipped"]),
                f"{a['avg']:.2f} s" if a["avg"] is not None else "—",
            ]
        )
    dep_rows = [
        [agent_mod.DEPENDENCIES[k].label, agent_mod.DEPENDENCIES[k].how_to_enable, str(n)]
        for k, n in d["deps"].most_common()
    ]
    if d["disabled_blocks"]:
        dep_rows.append(["Agent disabled by administrator", "—", str(d["disabled_blocks"])])
    sched: dict[str, Counter[str]] = {}
    for name, st, n in d["sched"]:
        sched.setdefault(name, Counter())[st] += int(n)
    buckets = p.bucket_labels()
    trig = {"manual": "Analyst request", "schedule": "Scheduled", "event": "Event (ingestion)"}

    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Workflows", str(d["total"])),
                Kpi("Completed", str(status.get("completed", 0)), tone="success"),
                Kpi(
                    "Blocked",
                    str(status.get("blocked", 0)),
                    "missing dependency",
                    "warning" if status.get("blocked") else "default",
                ),
                Kpi(
                    "Failed",
                    str(status.get("failed", 0)),
                    tone="critical" if status.get("failed") else "default",
                ),
            ]
        ),
        StackedSeries(
            f"Workflows started per {p.bucket}",
            [lbl for _, lbl in buckets],
            [("Workflows", "default", [d["daily"].get(b, 0) for b, _ in buckets])],
        ),
        Bars("Outcome", d["by_status"]),
        Bars("Trigger source", [(trig.get(k, k), n) for k, n in d["by_trigger"]]),
        Bars("Priority (rule-based ordinal, not a probability)", d["by_priority"], tone="high"),
        Table(
            "Event classes",
            ["Event class", "Workflows"],
            [[k, str(n)] for k, n in d["by_class"]],
            widths=[4, 1],
            mono_columns=(0,),
        ),
        Table(
            "Workflow log",
            ["Started", "Workflow", "Class", "Priority", "Agents", "Outcome"],
            [
                [
                    p.fmt(r.created_at),
                    (r.trigger.get("title") or r.event_class)[:70],
                    r.event_class,
                    r.priority,
                    str(len(r.steps)),
                    r.status,
                ]
                for r in d["runs"]
            ],
            widths=[1.25, 2.6, 1.9, 0.8, 0.7, 0.95],
            note=(
                f"Showing the {len(d['runs'])} most recent of {d['total']} workflows."
                if d["total"] > len(d["runs"])
                else None
            ),
            empty_text="No workflow was started in this period.",
        ),
        Table(
            "Escalations",
            ["Started", "Workflow", "Priority", "Outcome", "Reason"],
            [
                [
                    p.fmt(r.created_at),
                    (r.trigger.get("title") or r.event_class)[:70],
                    r.priority,
                    r.status,
                    r.escalation_reason or "",
                ]
                for r in d["escalations"]
            ],
            widths=[1.25, 2.6, 0.8, 0.95, 2.6],
            empty_text="No workflow was escalated in this period.",
        ),
        Table(
            "Agent execution",
            ["Agent", "Steps", "Succeeded", "Blocked", "Failed", "Skipped", "Avg time"],
            agent_rows,
            widths=[2.4, 0.8, 1, 0.9, 0.8, 0.9, 1],
            empty_text="No agent step ran in this period.",
        ),
        Table(
            "Blocking dependencies",
            ["Dependency", "How to enable", "Blocked steps"],
            dep_rows,
            widths=[3.5, 1.2, 1.2],
            empty_text="No step was blocked by a missing dependency.",
        ),
        Table(
            "Scheduled operations",
            ["Schedule", "Triggered", "Skipped (overlap)"],
            [[n, str(c["triggered"]), str(c["skipped_overlap"])] for n, c in sorted(sched.items())],
            widths=[3.5, 1.2, 1.4],
            empty_text="No scheduled operation came due in this period.",
        ),
    ]
    summary = {
        "total": d["total"],
        "escalated": d["escalated_total"],
        "succeeded": succeeded,
        "steps_total": steps_total,
        "blocked": blocked,
        "status": status,
        "top_class": d["by_class"][0] if d["by_class"] else None,
        "top_dep": d["deps"].most_common(1)[0] if d["deps"] else None,
    }
    return blocks, summary


async def _alerts(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from sqlalchemy import func, select

    from vexora.soc_operations.alerts.models import SEVERITIES, Alert

    w = [Alert.event_time >= p.start, Alert.event_time < p.end]
    by_sev = dict(
        (
            await db.execute(
                select(Alert.severity, func.count()).where(*w).group_by(Alert.severity)
            )
        ).all()
    )
    total = int(sum(by_sev.values()))
    orchestrated = int(
        await db.scalar(
            select(func.count())
            .select_from(Alert)
            .where(*w, Alert.orchestration_run_id.is_not(None))
        )
        or 0
    )
    by_cat = (
        await db.execute(
            select(Alert.category, func.count())
            .where(*w)
            .group_by(Alert.category)
            .order_by(func.count().desc())
        )
    ).all()
    top_rules = (
        await db.execute(
            select(Alert.rule_id, func.max(Alert.title), func.max(Alert.source_level), func.count())
            .where(*w)
            .group_by(Alert.rule_id)
            .order_by(func.count().desc())
            .limit(15)
        )
    ).all()
    top_assets = (
        await db.execute(
            select(Alert.asset, func.count())
            .where(*w, Alert.asset.is_not(None))
            .group_by(Alert.asset)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    tech = (
        select(func.jsonb_array_elements_text(Alert.mitre_techniques).label("t"))
        .where(*w)
        .subquery()
    )
    mitre = (
        await db.execute(
            select(tech.c.t, func.count())
            .group_by(tech.c.t)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    recent = (
        await db.scalars(select(Alert).where(*w).order_by(Alert.event_time.desc()).limit(100))
    ).all()
    series: dict[str, dict[Any, int]] = {}
    for sev in ("critical", "high", "medium", "low"):
        series[sev] = await collect._bucket_counts(
            db, select(Alert.id).where(*w, Alert.severity == sev), Alert.event_time, p
        )
    buckets = p.bucket_labels()
    tones = {"critical": "critical", "high": "high", "medium": "warning", "low": "success"}

    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Alerts", str(total), "received in period"),
                Kpi(
                    "Critical",
                    str(by_sev.get("critical", 0)),
                    tone="critical" if by_sev.get("critical") else "default",
                ),
                Kpi(
                    "High",
                    str(by_sev.get("high", 0)),
                    tone="high" if by_sev.get("high") else "default",
                ),
                Kpi("Sent to orchestrator", str(orchestrated), "at or above threshold"),
            ]
        ),
        StackedSeries(
            f"Alerts per {p.bucket} by severity",
            [lbl for _, lbl in buckets],
            [
                (s.capitalize(), tones[s], [series[s].get(b, 0) for b, _ in buckets])  # type: ignore[misc]
                for s in ("critical", "high", "medium", "low")
            ],
        ),
        Bars(
            "Severity (mapped from source level; source level preserved)",
            [(s, int(by_sev[s])) for s in SEVERITIES if by_sev.get(s)],
            tone="high",
        ),
        Bars("Category", [(str(k), int(n)) for k, n in by_cat]),
        Table(
            "Top detection rules",
            ["Rule", "Description", "Level", "Alerts"],
            [
                [r or "—", (t or "")[:90], str(lv) if lv is not None else "—", str(n)]
                for r, t, lv, n in top_rules
            ],
            widths=[0.8, 4.2, 0.6, 0.8],
            mono_columns=(0,),
        ),
        Table(
            "Most affected assets",
            ["Asset", "Alerts"],
            [[a, str(n)] for a, n in top_assets],
            widths=[4, 1],
            mono_columns=(0,),
            empty_text="No asset information in this period.",
        ),
        Bars(
            "MITRE ATT&CK techniques (as tagged by the source rule)",
            [(str(t), int(n)) for t, n in mitre],
            empty_text="No MITRE-tagged alert in this period.",
        ),
        Table(
            "Alert log (most recent)",
            ["Time", "Severity", "Rule", "Description", "Asset", "Orchestration"],
            [
                [
                    p.fmt(a.event_time),
                    a.severity,
                    a.rule_id or "—",
                    a.title[:70],
                    a.asset or "—",
                    "triggered"
                    if a.orchestration_run_id
                    else (a.orchestration_note or "below threshold")[:30],
                ]
                for a in recent
            ],
            widths=[1.25, 0.8, 0.6, 2.8, 1.2, 1.1],
            note=(f"Showing the 100 most recent of {total} alerts." if total > 100 else None),
            empty_text="No alert was received in this period.",
        ),
    ]
    return blocks, {"total": total, "by_sev": by_sev, "orchestrated": orchestrated}


async def _investigations(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from sqlalchemy import func, or_, select

    from vexora.soc_operations.investigations.models import (
        Investigation,
        InvestigationAlert,
        InvestigationAnalysis,
    )

    created = int(
        await db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.created_at >= p.start, Investigation.created_at < p.end)
        )
        or 0
    )
    concl_w = [Investigation.concluded_at >= p.start, Investigation.concluded_at < p.end]
    verdicts = dict(
        (
            await db.execute(
                select(Investigation.verdict, func.count())
                .where(*concl_w)
                .group_by(Investigation.verdict)
            )
        ).all()
    )
    concluded = int(sum(verdicts.values()))
    open_now = int(
        await db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.status.in_(["open", "in_progress"]))
        )
        or 0
    )
    ai_runs = dict(
        (
            await db.execute(
                select(InvestigationAnalysis.kind, func.count())
                .where(
                    InvestigationAnalysis.created_at >= p.start,
                    InvestigationAnalysis.created_at < p.end,
                    InvestigationAnalysis.status == "succeeded",
                )
                .group_by(InvestigationAnalysis.kind)
            )
        ).all()
    )
    rows = (
        await db.scalars(
            select(Investigation)
            .where(
                or_(
                    Investigation.created_at.between(p.start, p.end),
                    Investigation.updated_at.between(p.start, p.end),
                    Investigation.status.in_(["open", "in_progress"]),
                )
            )
            .order_by(Investigation.number.desc())
            .limit(100)
        )
    ).all()
    counts = (
        dict(
            (
                await db.execute(
                    select(InvestigationAlert.investigation_id, func.count())
                    .where(InvestigationAlert.investigation_id.in_([r.id for r in rows]))
                    .group_by(InvestigationAlert.investigation_id)
                )
            ).all()
        )
        if rows
        else {}
    )
    label = {
        "true_positive": "True positive",
        "false_positive": "False positive",
        "benign": "Benign",
        "inconclusive": "Inconclusive",
    }
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Started", str(created), "in period"),
                Kpi("Concluded", str(concluded), "in period"),
                Kpi(
                    "Open now",
                    str(open_now),
                    "open or in progress",
                    "high" if open_now else "default",
                ),
                Kpi(
                    "True positives",
                    str(verdicts.get("true_positive", 0)),
                    "concluded in period",
                    "critical" if verdicts.get("true_positive") else "default",
                ),
            ]
        ),
        Bars(
            "Conclusions in period (analyst verdicts)",
            [(label[v], int(n)) for v, n in verdicts.items() if v in label],
            empty_text="No investigation was concluded in this period.",
        ),
        Table(
            "Investigations",
            ["Ref", "Title", "Severity", "Status", "Verdict", "Alerts", "Conclusion"],
            [
                [
                    f"INV-{r.number:04d}",
                    r.title[:60],
                    r.severity,
                    r.status.replace("_", " "),
                    label.get(r.verdict or "", "—"),
                    str(counts.get(r.id, 0)),
                    (r.conclusion or "—")[:90],
                ]
                for r in rows
            ],
            widths=[0.8, 2.2, 0.7, 0.8, 0.9, 0.5, 2.4],
            mono_columns=(0,),
            note=(
                f"AI support in period: {ai_runs.get('analysis', 0)} analyses and "
                f"{ai_runs.get('copilot', 0)} copilot answers. Verdicts are analyst decisions; "
                "AI output is advisory."
            ),
            empty_text="No investigation was active in this period.",
        ),
    ]
    return blocks, {
        "created": created,
        "concluded": concluded,
        "open": open_now,
        "true_positive": int(verdicts.get("true_positive", 0)),
    }


async def _attack_graph(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from sqlalchemy import and_, func, select
    from sqlalchemy.orm import aliased

    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.correlation.graph import tactic_sequence
    from vexora.soc_operations.correlation.models import AlertEntity, Entity

    w = [AlertEntity.event_time >= p.start, AlertEntity.event_time < p.end]
    entities = int(
        await db.scalar(select(func.count(func.distinct(AlertEntity.entity_id))).where(*w)) or 0
    )
    x, y = aliased(AlertEntity), aliased(AlertEntity)
    pair_q = (
        select(x.entity_id.label("a"), y.entity_id.label("b"))
        .join(y, and_(x.alert_id == y.alert_id, x.entity_id < y.entity_id))
        .where(x.event_time >= p.start, x.event_time < p.end)
        .distinct()
        .subquery()
    )
    pairs = int(await db.scalar(select(func.count()).select_from(pair_q)) or 0)
    eu, eh = aliased(Entity), aliased(Entity)
    multi_host = (
        await db.execute(
            select(eu.value, func.count(func.distinct(eh.id)))
            .select_from(x)
            .join(eu, and_(eu.id == x.entity_id, eu.type == "user"))
            .join(y, y.alert_id == x.alert_id)
            .join(eh, and_(eh.id == y.entity_id, eh.type == "host"))
            .where(x.event_time >= p.start, x.event_time < p.end)
            .group_by(eu.value)
            .having(func.count(func.distinct(eh.id)) >= 2)
            .order_by(func.count(func.distinct(eh.id)).desc())
            .limit(10)
        )
    ).all()
    degree = func.count(func.distinct(y.entity_id))
    top = (
        await db.execute(
            select(Entity.type, Entity.value, func.count(func.distinct(x.alert_id)), degree)
            .select_from(x)
            .join(Entity, Entity.id == x.entity_id)
            .outerjoin(y, and_(y.alert_id == x.alert_id, y.entity_id != x.entity_id))
            .where(x.event_time >= p.start, x.event_time < p.end)
            .group_by(Entity.id)
            .order_by(degree.desc(), func.count(func.distinct(x.alert_id)).desc())
            .limit(15)
        )
    ).all()
    # Tactic sequence per host (rule-based, from source MITRE tags).
    host_rows = (
        await db.execute(
            select(Entity.value, Alert)
            .join(AlertEntity, AlertEntity.entity_id == Entity.id)
            .join(Alert, Alert.id == AlertEntity.alert_id)
            .where(Entity.type == "host", *w, func.jsonb_array_length(Alert.mitre_tactics) > 0)
        )
    ).all()
    per_host: dict[str, list[Any]] = {}
    for host, alert in host_rows:
        per_host.setdefault(host, []).append(alert)
    sequences = []
    for host, alerts in per_host.items():
        seq = tactic_sequence(alerts)
        if len(seq["steps"]) >= 2:
            sequences.append((host, seq))
    sequences.sort(key=lambda hs: -len(hs[1]["steps"]))
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Entities", str(entities), "seen in alerts in period"),
                Kpi("Correlated pairs", str(pairs), "entities sharing an alert"),
                Kpi(
                    "Users on 2+ hosts",
                    str(len(multi_host)),
                    "same user, several hosts",
                    "high" if multi_host else "default",
                ),
                Kpi(
                    "Hosts with 2+ tactics",
                    str(len(sequences)),
                    "source MITRE tags",
                    "high" if sequences else "default",
                ),
            ]
        ),
        Table(
            "Most connected entities",
            ["Type", "Entity", "Alerts", "Linked entities"],
            [[t, v[:60], str(n), str(d)] for t, v, n, d in top],
            widths=[0.8, 3.4, 0.8, 1.2],
            mono_columns=(1,),
            empty_text="No entity was observed in this period.",
        ),
        Table(
            "Users seen on several hosts",
            ["User", "Hosts"],
            [[u, str(n)] for u, n in multi_host],
            widths=[4, 1],
            mono_columns=(0,),
            empty_text="No user appeared on more than one host in this period.",
        ),
        Table(
            "Tactic sequences per host (rule-based)",
            ["Host", "Tactics in order of first appearance", "Kill-chain order"],
            [
                [
                    h[:40],
                    " → ".join(s["tactic"] for s in seq["steps"]),
                    "yes" if seq["follows_kill_chain_order"] else "no",
                ]
                for h, seq in sequences[:15]
            ],
            widths=[1.6, 4.0, 1.0],
            mono_columns=(0,),
            note="Built from structured alert fields and the source rules' MITRE tags; no AI "
            "inference. A sequence is a lead for investigation, not proof of an attack path.",
            empty_text="No host showed two or more MITRE tactics in this period.",
        ),
    ]
    return blocks, {"entities": entities, "pairs": pairs, "sequences": len(sequences)}


async def _incidents(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from statistics import median

    from sqlalchemy import func, or_, select

    from vexora.soc_operations.incidents.models import ESCALATION_LEVELS, Incident, IncidentEntry
    from vexora.soc_operations.incidents.service import metrics

    opened = (
        await db.scalars(
            select(Incident).where(Incident.created_at >= p.start, Incident.created_at < p.end)
        )
    ).all()
    closed = (
        await db.scalars(
            select(Incident).where(Incident.closed_at >= p.start, Incident.closed_at < p.end)
        )
    ).all()
    open_now = (await db.scalars(select(Incident).where(Incident.status != "closed"))).all()
    escalations = int(
        await db.scalar(
            select(func.count())
            .select_from(IncidentEntry)
            .where(
                IncidentEntry.kind == "escalation",
                IncidentEntry.created_at >= p.start,
                IncidentEntry.created_at < p.end,
            )
        )
        or 0
    )

    def med(key: str, rows: Any) -> str:
        vals = [v for r in rows if (v := metrics(r)[key]) is not None]
        if not vals:
            return "—"
        s = int(median(vals))
        h, rem = divmod(s, 3600)
        return f"{h} h {rem // 60} m" if h else f"{rem // 60} m"

    involved = (
        await db.scalars(
            select(Incident)
            .where(
                or_(
                    Incident.created_at.between(p.start, p.end),
                    Incident.updated_at.between(p.start, p.end),
                    Incident.status != "closed",
                )
            )
            .order_by(Incident.priority, Incident.number.desc())
            .limit(100)
        )
    ).all()
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Opened", str(len(opened)), "in period"),
                Kpi("Closed", str(len(closed)), "in period"),
                Kpi(
                    "Open now", str(len(open_now)), "not closed", "high" if open_now else "default"
                ),
                Kpi(
                    "P1/P2 open",
                    str(sum(1 for i in open_now if i.priority in ("P1", "P2"))),
                    "highest priority",
                    "critical" if any(i.priority == "P1" for i in open_now) else "default",
                ),
            ]
        ),
        KpiRow(
            [
                Kpi(
                    "Median time to acknowledge",
                    med("time_to_acknowledge", opened),
                    "from earliest evidence",
                ),
                Kpi(
                    "Median time to contain",
                    med("time_to_contain", opened),
                    "incidents opened in period",
                ),
                Kpi(
                    "Median time to close",
                    med("time_to_close", closed),
                    "incidents closed in period",
                ),
                Kpi("Escalations", str(escalations), "level raised in period"),
            ]
        ),
        Bars(
            "Opened by severity",
            [
                (s, sum(1 for i in opened if i.severity == s))
                for s in ("critical", "high", "medium", "low", "informational")
                if any(i.severity == s for i in opened)
            ],
            tone="high",
            empty_text="No incident was opened in this period.",
        ),
        Bars(
            "Opened by category",
            sorted(
                [
                    (c, sum(1 for i in opened if i.category == c))
                    for c in {i.category for i in opened}
                ],
                key=lambda x: -x[1],
            ),
            empty_text="No incident was opened in this period.",
        ),
        Table(
            "Incidents",
            ["Ref", "Title", "Priority", "Severity", "Status", "Escalation", "Detected"],
            [
                [
                    f"INC-{i.number:04d}",
                    i.title[:55],
                    i.priority,
                    i.severity,
                    i.status + (f" ({i.resolution})" if i.resolution else ""),
                    ESCALATION_LEVELS[i.escalation_level],
                    p.fmt(i.detected_at),
                ]
                for i in involved
            ],
            widths=[0.8, 2.6, 0.6, 0.8, 1.3, 0.8, 1.2],
            mono_columns=(0,),
            note="Times are measured from the earliest linked evidence (alert time), not from when "
            "the incident record was created.",
            empty_text="No incident was active in this period.",
        ),
    ]
    return blocks, {"opened": len(opened), "closed": len(closed), "open": len(open_now)}


async def _vulnerabilities(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from sqlalchemy import func, select

    from vexora.threat_intelligence.threat_intel.models import CveIntel
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding as F
    from vexora.threat_intelligence.vulnerabilities.service import priority

    active = F.status == "active"
    by_sev = dict(
        (
            await db.execute(select(F.severity, func.count()).where(active).group_by(F.severity))
        ).all()
    )
    per_cve = (
        await db.execute(
            select(
                F.cve,
                func.max(F.cvss_score),
                func.count(func.distinct(F.asset)),
                CveIntel.kev,
                CveIntel.epss,
            )
            .outerjoin(CveIntel, CveIntel.cve == F.cve)
            .where(active)
            .group_by(F.cve, CveIntel.kev, CveIntel.epss)
        )
    ).all()
    ranked = sorted(
        [
            (cve, priority(kev=bool(kev), epss=epss, cvss=cvss), cvss, epss, bool(kev), int(n))
            for cve, cvss, n, kev, epss in per_cve
        ],
        key=lambda r: ({"urgent": 0, "high": 1, "medium": 2, "low": 3}[r[1]], -(r[2] or 0), -r[5]),
    )
    new_in_period = int(
        await db.scalar(
            select(func.count()).select_from(F).where(F.first_seen >= p.start, F.first_seen < p.end)
        )
        or 0
    )
    resolved_in_period = int(
        await db.scalar(
            select(func.count())
            .select_from(F)
            .where(F.resolved_at >= p.start, F.resolved_at < p.end)
        )
        or 0
    )
    assets = (
        await db.execute(
            select(F.asset, func.count())
            .where(active)
            .group_by(F.asset)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    asset_total = int(
        await db.scalar(select(func.count(func.distinct(F.asset))).where(active)) or 0
    )
    kev_n = sum(1 for r in ranked if r[4])
    urgent_high = sum(1 for r in ranked if r[1] in ("urgent", "high"))
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Active findings", str(int(sum(by_sev.values()))), "current state"),
                Kpi("Affected assets", str(asset_total), "with active findings"),
                Kpi(
                    "Known exploited",
                    str(kev_n),
                    "CVEs in CISA KEV",
                    "critical" if kev_n else "default",
                ),
                Kpi(
                    "Urgent/high priority",
                    str(urgent_high),
                    "CVEs (rule-based)",
                    "high" if urgent_high else "default",
                ),
            ]
        ),
        KpiRow(
            [
                Kpi("New in period", str(new_in_period), "findings first seen"),
                Kpi("Resolved in period", str(resolved_in_period), "no longer reported"),
                Kpi("Critical", str(by_sev.get("critical", 0)), "active findings"),
                Kpi("High", str(by_sev.get("high", 0)), "active findings"),
            ]
        ),
        Bars(
            "Active findings by severity",
            [
                (s, int(by_sev[s]))
                for s in ("critical", "high", "medium", "low", "informational")
                if by_sev.get(s)
            ],
            tone="high",
            empty_text="No vulnerability data imported (Wazuh vulnerability detector).",
        ),
        Table(
            "Top CVEs by remediation priority",
            ["CVE", "Priority", "CVSS", "EPSS", "KEV", "Assets"],
            [
                [
                    c,
                    pr,
                    f"{cv:.1f}" if cv is not None else "—",
                    f"{ep * 100:.1f}%" if ep is not None else "—",
                    "yes" if kev else "no",
                    str(n),
                ]
                for c, pr, cv, ep, kev, n in ranked[:25]
            ],
            widths=[1.4, 0.8, 0.6, 0.7, 0.5, 0.6],
            mono_columns=(0,),
            note="Priority: urgent = in CISA KEV; high = EPSS ≥ 10% or CVSS ≥ 9; "
            "medium = EPSS ≥ 1% or CVSS ≥ 7; low = otherwise. "
            "KEV/EPSS need those public feeds enabled.",
            empty_text="No active vulnerability finding.",
        ),
        Table(
            "Most exposed assets",
            ["Asset", "Active findings"],
            [[a, str(n)] for a, n in assets],
            widths=[4, 1],
            mono_columns=(0,),
            empty_text="No asset with active findings.",
        ),
    ]
    return blocks, {"active": int(sum(by_sev.values())), "kev": kev_n}


async def _cases(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    from sqlalchemy import func, or_, select

    from vexora.soc_operations.incidents.models import (
        Incident,
        IncidentEntry,
        IncidentEvidence,
        IncidentTask,
    )

    involved = (
        await db.scalars(
            select(Incident)
            .where(
                Incident.created_at < p.end,
                or_(Incident.closed_at.is_(None), Incident.closed_at >= p.start),
            )
            .order_by(Incident.created_at)
        )
    ).all()
    ids = [i.id for i in involved]

    async def per(model: Any, col: Any, *where: Any) -> dict[Any, int]:
        if not ids:
            return {}
        rows = await db.execute(select(col, func.count()).where(col.in_(ids), *where).group_by(col))
        return {k: int(n) for k, n in rows.all()}

    ev = await per(
        IncidentEvidence, IncidentEvidence.incident_id, IncidentEvidence.created_at < p.end
    )
    notes = await per(
        IncidentEntry,
        IncidentEntry.incident_id,
        IncidentEntry.kind == "note",
        IncidentEntry.created_at >= p.start,
        IncidentEntry.created_at < p.end,
    )
    tasks = await per(IncidentTask, IncidentTask.incident_id, IncidentTask.status == "open")
    added = int(
        await db.scalar(
            select(func.count())
            .select_from(IncidentEvidence)
            .where(IncidentEvidence.created_at >= p.start, IncidentEvidence.created_at < p.end)
        )
        or 0
    )
    unassigned = sum(1 for i in involved if i.status != "closed" and i.assignee_id is None)
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Cases active in period", str(len(involved))),
                Kpi("Evidence files added", str(added)),
                Kpi(
                    "Open cases without owner",
                    str(unassigned),
                    tone="warning" if unassigned else "default",
                ),
            ]
        ),
        Table(
            "Cases",
            ["Ref", "Title", "Status", "Owner", "Evidence", "Notes (period)", "Open tasks", "Age"],
            [
                [
                    f"INC-{i.number:04d}",
                    i.title[:50],
                    i.status,
                    "assigned" if i.assignee_id else "—",
                    str(ev.get(i.id, 0)),
                    str(notes.get(i.id, 0)),
                    str(tasks.get(i.id, 0)),
                    f"{max(0, ((i.closed_at or p.end) - i.created_at).days)} d",
                ]
                for i in involved
            ],
            widths=[0.8, 2.6, 1.0, 0.8, 0.7, 0.8, 0.7, 0.6],
            mono_columns=(0,),
            note="Evidence files are immutable and verified against their SHA-256 on every "
            "download.",
            empty_text="No case was active in this period.",
        ),
    ]
    return blocks, {"active": len(involved), "evidence_added": added}


async def _response(db: AsyncSession, p: collect.Period) -> list[Any]:
    from sqlalchemy import select

    from vexora.automation.response.models import ResponseAction

    return list(
        (
            await db.scalars(
                select(ResponseAction)
                .where(
                    ResponseAction.created_at >= p.start,
                    ResponseAction.created_at < p.end,
                )
                .order_by(ResponseAction.created_at)
            )
        ).all()
    )


async def _response_actions(
    db: AsyncSession, p: collect.Period
) -> tuple[list[Any], dict[str, Any]]:
    from vexora.automation.response.capabilities import CAPABILITIES

    rows = await _response(db, p)
    by_status = Counter(a.status for a in rows)
    by_cap = Counter(
        CAPABILITIES[a.capability].label if a.capability in CAPABILITIES else a.capability
        for a in rows
    )
    by_system = Counter(a.connector_name for a in rows)
    failed = [a for a in rows if a.status == "failed"]
    undone = [a for a in rows if a.reverses_id]
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Actions requested", str(len(rows))),
                Kpi("Succeeded", str(by_status["succeeded"]), tone="success"),
                Kpi("Failed", str(len(failed)), tone="critical" if failed else "default"),
                Kpi("Undo / expiry actions", str(len(undone))),
            ]
        ),
        Bars("Actions by type", by_cap.most_common(10)),
        Bars("Actions by target system", by_system.most_common(10)),
        Table(
            "Failed actions",
            ["When", "Action", "Target", "System", "Error"],
            [
                [
                    p.fmt(a.created_at),
                    a.capability,
                    a.target,
                    a.connector_name,
                    (a.error or "")[:80],
                ]
                for a in failed
            ],
            widths=[1.1, 1.2, 1.2, 1.0, 3.0],
            empty_text="No action failed in this period.",
        ),
    ]
    return blocks, {
        "requested": len(rows),
        "succeeded": by_status["succeeded"],
        "failed": len(failed),
    }


async def _approvals(db: AsyncSession, p: collect.Period) -> tuple[list[Any], dict[str, Any]]:
    rows = [a for a in await _response(db, p) if a.reviewed_at or a.status == "requested"]
    decided = [a for a in rows if a.reviewed_at]
    waits = sorted(
        (a.reviewed_at - a.created_at).total_seconds() / 60
        for a in decided
        if a.reviewed_by_label != "auto (duration approved)"
    )
    self_approved = [a for a in decided if (a.review_note or "").startswith("[self-approval]")]
    pending = [a for a in rows if a.status == "requested"]
    rejected = [a for a in decided if a.status == "rejected"]
    median = f"{waits[len(waits) // 2]:.0f} min" if waits else "—"
    blocks: list[Any] = [
        KpiRow(
            [
                Kpi("Decisions", str(len(decided))),
                Kpi("Rejected", str(len(rejected))),
                Kpi(
                    "Self-approved (justified)",
                    str(len(self_approved)),
                    tone="warning" if self_approved else "default",
                ),
                Kpi("Waiting now", str(len(pending)), tone="warning" if pending else "default"),
                Kpi("Median time to decision", median),
            ]
        ),
        Table(
            "Decisions",
            ["Requested", "Action", "Target", "Requested by", "Decision", "Reviewer", "Note"],
            [
                [
                    p.fmt(a.created_at),
                    a.capability,
                    a.target,
                    a.requested_by_label[:30],
                    "rejected" if a.status == "rejected" else "approved",
                    (a.reviewed_by_label or "")[:30],
                    (a.review_note or "")[:60],
                ]
                for a in decided
            ],
            widths=[1.1, 1.1, 1.1, 1.3, 0.8, 1.3, 2.0],
            note="Each approval is bound to the SHA-256 of the exact request the reviewer saw; "
            "expiry reversals are pre-approved by the original approval.",
            empty_text="No approval decision in this period.",
        ),
    ]
    return blocks, {"decisions": len(decided), "pending": len(pending)}


BUILDERS: dict[
    str, Callable[[AsyncSession, collect.Period], Awaitable[tuple[list[Any], dict[str, Any]]]]
] = {
    "execution_history": _execution_history,
    "alerts": _alerts,
    "investigations": _investigations,
    "attack_graph": _attack_graph,
    "incidents": _incidents,
    "vulnerabilities": _vulnerabilities,
    "cases": _cases,
    "response_actions": _response_actions,
    "approvals": _approvals,
}


async def configured_sources(db: AsyncSession) -> frozenset[str]:
    from sqlalchemy import select

    from vexora.integrations.connectors.models import Connector

    has_siem = await db.scalar(select(Connector.id).where(Connector.kind == "siem").limit(1))
    return frozenset({"siem"}) if has_siem else frozenset()


def section_status(
    permissions: frozenset[str], sources: frozenset[str] = frozenset()
) -> list[dict[str, Any]]:
    """Per-section availability for a given reader (used by the UI and the report)."""
    out = []
    for s in SECTIONS:
        if not s.implemented:
            state, note = "not_available", f"Module not yet available ({s.how_to_enable})"
        elif s.requires_source and s.requires_source not in sources:
            state, note = (
                "not_available",
                "No SIEM connector configured (Integrations → SIEM Connectors)",
            )
        elif not (s.any_of & permissions):
            state, note = "insufficient_permission", "Requires " + " or ".join(sorted(s.any_of))
        else:
            state, note = "included", s.intro
        out.append({"key": s.key, "title": s.title, "state": state, "note": note})
    return out


def included_sections(coverage: list[CoverageItem]) -> list[dict[str, Any]]:
    """Sections whose data went into a generated report, with the permissions they need.

    Persisted with the report so that reading it later can be held to the same
    per-section rule as generating it.
    """
    included = {c.label for c in coverage if c.included}
    return [{"key": s.key, "any_of": sorted(s.any_of)} for s in SECTIONS if s.title in included]


def reader_may_read(parameters: dict[str, Any], permissions: frozenset[str]) -> bool:
    """True when the reader holds one permission of every section the report contains.

    Reports stored before the included sections were recorded are treated as
    containing every section (fail closed).
    """
    recorded = parameters.get("sections_included") if parameters else None
    if isinstance(recorded, list):
        try:
            needed = [frozenset(str(p) for p in s["any_of"]) for s in recorded]
        except (TypeError, KeyError):
            needed = [s.any_of for s in SECTIONS]
    else:
        needed = [s.any_of for s in SECTIONS]
    return all(n & permissions for n in needed)


async def build(
    db: AsyncSession, p: collect.Period, permissions: frozenset[str]
) -> tuple[list[Kpi], list[str], list[CoverageItem], list[Section]]:
    await agent_mod.refresh_dependencies(db)
    sections: list[Section] = []
    coverage: list[CoverageItem] = []
    summaries: dict[str, dict[str, Any]] = {}
    sources = await configured_sources(db)
    for spec, st in zip(SECTIONS, section_status(permissions, sources), strict=True):
        if st["state"] == "included":
            blocks, summary = await BUILDERS[spec.key](db, p)
            summaries[spec.key] = summary
            sections.append(Section(spec.title, spec.intro, blocks))
            coverage.append(CoverageItem(spec.title, True, spec.intro))
        elif st["state"] == "insufficient_permission":
            sections.append(
                Section(
                    spec.title,
                    spec.intro,
                    [
                        Unavailable(
                            reason="This section was omitted because the report author lacks "
                            "the required "
                            "permission.",
                            how_to_enable=None,
                            prerequisites=[st["note"]],
                            planned_contents=[],
                            kind="insufficient_permission",
                        )
                    ],
                )
            )
            coverage.append(CoverageItem(spec.title, False, "Omitted: insufficient permission"))
        elif spec.implemented and spec.requires_source:
            # The module exists; only its data source is missing.
            sections.append(
                Section(
                    spec.title,
                    spec.intro,
                    [
                        Unavailable(
                            reason="No SIEM connector is configured in this installation, "
                            "so this section contains no data. No figures are estimated.",
                            how_to_enable=None,
                            prerequisites=[
                                "Configure and enable a connector under "
                                "Integrations → SIEM Connectors"
                            ],
                            planned_contents=list(spec.planned_contents),
                        )
                    ],
                )
            )
            coverage.append(CoverageItem(spec.title, False, "No SIEM connector configured"))
        else:
            sections.append(
                Section(
                    spec.title,
                    spec.intro,
                    [
                        Unavailable(
                            reason=f"The {spec.title} module is not yet available in this "
                            "installation, so "
                            "this section contains no data. No figures are estimated.",
                            how_to_enable=spec.how_to_enable,
                            prerequisites=list(spec.prerequisites),
                            planned_contents=list(spec.planned_contents),
                        )
                    ],
                )
            )
            coverage.append(
                CoverageItem(spec.title, False, f"Module not yet available ({spec.how_to_enable})")
            )

    eh = summaries.get("execution_history")
    na = Kpi("", "N/A", "module not yet available", "info")
    kpis = [
        (
            Kpi("Alerts", str(summaries["alerts"]["total"]), "received in period")
            if "alerts" in summaries
            else Kpi("Alerts", na.value, "no SIEM data source", "info")
        ),
        (
            Kpi("Incidents", str(summaries["incidents"]["opened"]), "opened in period")
            if "incidents" in summaries
            else Kpi("Incidents", na.value, na.note, "info")
        ),
        Kpi("Workflows", str(eh["total"]) if eh else "—", "orchestrator runs"),
        Kpi(
            "Escalations",
            str(eh["escalated"]) if eh else "—",
            "required human review",
            "high" if eh and eh["escalated"] else "default",
        ),
    ]
    included = [c.label for c in coverage if c.included]
    missing = [c.label for c in coverage if not c.included]
    hl = [
        f"{len(included)} of {len(SECTIONS)} report sections contain data: "
        f"{', '.join(included) or 'none'}.",
    ]
    if missing:
        hl.append(
            f"Not available in this installation: {', '.join(missing)}. These sections "
            "state their prerequisites; no values are estimated."
        )
    if eh:
        s = eh["status"]
        hl.append(
            f"{eh['total']} orchestrator workflow(s) ran; {s.get('completed', 0)} completed, "
            f"{s.get('blocked', 0)} blocked by missing dependencies, {s.get('failed', 0)} failed."
        )
        if eh["escalated"]:
            hl.append(f"{eh['escalated']} workflow(s) were escalated for human analyst review.")
        if eh["top_dep"]:
            dep, n = eh["top_dep"]
            hl.append(f"Most common blocker: {agent_mod.DEPENDENCIES[dep].label} ({n} step(s)).")
    return kpis, hl, coverage, sections
