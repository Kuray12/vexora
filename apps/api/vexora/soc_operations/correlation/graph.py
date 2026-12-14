"""Attack graph and timeline built from ingested alerts and their entities.

Every edge says how it is known:
* ``observed``   alert → entity: the entity is a structured field of that alert.
* ``correlated`` entity ↔ entity: both appear in the same alert(s); evidence lists them.
* ``temporal``   alert → alert: consecutive alerts on the same entity, in time order.
Nothing here is inferred by AI. The tactic sequence is rule-based (source MITRE
tags in time order) and is not proof of an attack path.
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import combinations, pairwise
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, ValidationFailed
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation.models import AlertEntity, Entity
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationEntry,
)

MAX_SEED_ALERTS = 200
KILL_CHAIN = (
    "reconnaissance",
    "resource development",
    "initial access",
    "execution",
    "persistence",
    "privilege escalation",
    "defense evasion",
    "credential access",
    "discovery",
    "lateral movement",
    "collection",
    "command and control",
    "exfiltration",
    "impact",
)
_TZ = re.compile(r"(Z|[+-]\d{2}:?\d{2})$")


def tactic_key(t: str) -> str:
    return (
        re.sub(r"(?<!^)(?=[A-Z])", " ", t.strip())
        .replace("_", " ")
        .replace("-", " ")
        .lower()
        .replace("  ", " ")
    )


@dataclass
class Seed:
    kind: str  # investigation | alert | entity
    label: str
    alert_ids: list[uuid.UUID] = field(default_factory=list)
    entity_ids: list[uuid.UUID] = field(default_factory=list)
    start: datetime | None = None
    end: datetime | None = None
    investigation_id: uuid.UUID | None = None


async def resolve_seed(
    db: AsyncSession,
    *,
    investigation_id: uuid.UUID | None,
    alert_id: uuid.UUID | None,
    entity_id: uuid.UUID | None,
    hours: int,
) -> Seed:
    if sum(x is not None for x in (investigation_id, alert_id, entity_id)) != 1:
        raise ValidationFailed(
            "Give exactly one of investigation_id, alert_id or entity_id.", code="invalid_seed"
        )
    pad = timedelta(hours=hours)
    if investigation_id:
        inv = await db.get(Investigation, investigation_id)
        if inv is None:
            raise NotFound("Investigation not found.")
        rows = (
            await db.execute(
                select(Alert.id, Alert.event_time)
                .join(InvestigationAlert, InvestigationAlert.alert_id == Alert.id)
                .where(InvestigationAlert.investigation_id == inv.id)
                .order_by(Alert.event_time)
                .limit(MAX_SEED_ALERTS)
            )
        ).all()
        times = [t for _, t in rows]
        return Seed(
            "investigation",
            f"INV-{inv.number:04d} {inv.title}",
            [i for i, _ in rows],
            [],
            min(times) - pad if times else None,
            max(times) + pad if times else None,
            inv.id,
        )
    if alert_id:
        a = await db.get(Alert, alert_id)
        if a is None:
            raise NotFound("Alert not found.")
        return Seed("alert", a.title, [a.id], [], a.event_time - pad, a.event_time + pad)
    e = await db.get(Entity, entity_id)
    if e is None:
        raise NotFound("Entity not found.")
    return Seed(
        "entity",
        f"{e.type}={e.value}",
        [],
        [e.id],
        e.last_seen - pad,
        e.last_seen + timedelta(minutes=1),
    )


def _alert_node(a: Alert, seed_ids: set[uuid.UUID]) -> dict[str, Any]:
    return {
        "id": f"a:{a.id}",
        "kind": "alert",
        "ref": str(a.id),
        "label": a.title,
        "severity": a.severity,
        "status": a.status,
        "time": a.event_time.isoformat(),
        "rule_id": a.rule_id,
        "mitre_techniques": a.mitre_techniques,
        "mitre_tactics": a.mitre_tactics,
        "seed": a.id in seed_ids,
    }


async def build_graph(
    db: AsyncSession,
    seed: Seed,
    *,
    hops: int = 1,
    max_alerts: int = 150,
) -> dict[str, Any]:
    seed_ids = set(seed.alert_ids)
    entity_ids = set(seed.entity_ids)
    if seed.alert_ids:
        entity_ids |= set(
            (
                await db.scalars(
                    select(AlertEntity.entity_id).where(AlertEntity.alert_id.in_(seed.alert_ids))
                )
            ).all()
        )
    alert_ids = set(seed_ids)
    truncated = False
    if entity_ids and seed.start and seed.end:
        related = (
            await db.execute(
                select(AlertEntity.alert_id, AlertEntity.event_time)
                .where(
                    AlertEntity.entity_id.in_(entity_ids),
                    AlertEntity.event_time.between(seed.start, seed.end),
                )
                .distinct()
                .order_by(AlertEntity.event_time.desc())
                .limit(max_alerts + 1)
            )
        ).all()
        truncated = len(related) > max_alerts
        alert_ids |= {r[0] for r in related[:max_alerts]}
    alerts = {
        a.id: a for a in (await db.scalars(select(Alert).where(Alert.id.in_(alert_ids)))).all()
    }
    links = (
        await db.execute(
            select(AlertEntity.alert_id, AlertEntity.entity_id).where(
                AlertEntity.alert_id.in_(alert_ids)
            )
        )
    ).all()
    if hops < 2:  # only entities touching the seed (or the seed entity itself)
        links = [(a, e) for a, e in links if e in entity_ids]
    ents = {
        e.id: e
        for e in (
            await db.scalars(
                select(Entity).where(Entity.id.in_({e for _, e in links} | entity_ids))
            )
        ).all()
    }

    nodes = [_alert_node(a, seed_ids) for a in sorted(alerts.values(), key=lambda x: x.event_time)]
    nodes += [
        {
            "id": f"e:{e.id}",
            "kind": e.type,
            "ref": str(e.id),
            "label": e.value,
            "alert_count": e.alert_count,
            "first_seen": e.first_seen.isoformat(),
            "last_seen": e.last_seen.isoformat(),
            "seed": e.id in set(seed.entity_ids),
        }
        for e in ents.values()
    ]
    edges: list[dict[str, Any]] = []
    by_alert: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    by_entity: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for a_id, e_id in links:
        if a_id in alerts and e_id in ents:
            by_alert[a_id].append(e_id)
            by_entity[e_id].append(a_id)
            edges.append(
                {
                    "source": f"a:{a_id}",
                    "target": f"e:{e_id}",
                    "kind": "observed",
                    "evidence": [str(a_id)],
                }
            )
    pairs: dict[tuple[uuid.UUID, uuid.UUID], list[uuid.UUID]] = defaultdict(list)
    for a_id, e_list in by_alert.items():
        for x, y in combinations(sorted(set(e_list), key=str)[:12], 2):
            pairs[(x, y)].append(a_id)
    for (x, y), evidence in pairs.items():
        edges.append(
            {
                "source": f"e:{x}",
                "target": f"e:{y}",
                "kind": "correlated",
                "weight": len(evidence),
                "evidence": [str(i) for i in evidence[:10]],
            }
        )
    seen: set[tuple[uuid.UUID, uuid.UUID]] = set()
    for e_id, a_list in by_entity.items():
        ordered = sorted(set(a_list), key=lambda i: alerts[i].event_time)
        for prev, nxt in pairwise(ordered):
            if (prev, nxt) in seen:
                continue
            seen.add((prev, nxt))
            gap = (alerts[nxt].event_time - alerts[prev].event_time).total_seconds()
            edges.append(
                {
                    "source": f"a:{prev}",
                    "target": f"a:{nxt}",
                    "kind": "temporal",
                    "via": f"e:{e_id}",
                    "gap_seconds": int(gap),
                    "evidence": [str(prev), str(nxt)],
                }
            )
    return {
        "seed": {"kind": seed.kind, "label": seed.label},
        "window": {
            "start": seed.start.isoformat() if seed.start else None,
            "end": seed.end.isoformat() if seed.end else None,
        },
        "nodes": nodes,
        "edges": edges,
        "tactic_sequence": tactic_sequence(list(alerts.values())),
        "truncated": truncated,
        "counts": {"alerts": len(alerts), "entities": len(ents), "edges": len(edges)},
    }


def tactic_sequence(alerts: list[Alert]) -> dict[str, Any]:
    """Source MITRE tactics in order of first appearance (rule-based, not proof)."""
    first: dict[str, tuple[datetime, list[str]]] = {}
    for a in sorted(alerts, key=lambda x: x.event_time):
        for t in a.mitre_tactics:
            k = tactic_key(t)
            if k not in KILL_CHAIN:
                continue
            if k not in first:
                first[k] = (a.event_time, [])
            first[k][1].append(str(a.id))
    steps = sorted(first.items(), key=lambda kv: kv[1][0])
    idx = [KILL_CHAIN.index(k) for k, _ in steps]
    return {
        "steps": [
            {"tactic": k, "first_seen": t.isoformat(), "alert_ids": ids[:20]}
            for k, (t, ids) in steps
        ],
        "follows_kill_chain_order": len(idx) >= 2 and idx == sorted(idx),
        "note": "Tactics come from the source rules' MITRE tags, in order of first appearance. "
        "This is a rule-based sequence, not proof of an attack path.",
    }


def _tz(raw: str | None) -> str | None:
    m = _TZ.search(raw or "")
    return None if not m else ("UTC" if m.group(1) == "Z" else m.group(1))


async def build_timeline(
    db: AsyncSession,
    seed: Seed,
    *,
    include_analyst: bool = True,
    limit: int = 500,
) -> dict[str, Any]:
    if seed.kind == "investigation":
        ids = set(seed.alert_ids)
    else:
        ents = set(seed.entity_ids)
        if seed.alert_ids:
            ents |= set(
                (
                    await db.scalars(
                        select(AlertEntity.entity_id).where(
                            AlertEntity.alert_id.in_(seed.alert_ids)
                        )
                    )
                ).all()
            )
        ids = set(seed.alert_ids)
        if ents and seed.start and seed.end:
            ids |= set(
                (
                    await db.scalars(
                        select(AlertEntity.alert_id)
                        .where(
                            AlertEntity.entity_id.in_(ents),
                            AlertEntity.event_time.between(seed.start, seed.end),
                        )
                        .distinct()
                        .limit(limit + 1)
                    )
                ).all()
            )
    alerts = (
        await db.scalars(
            select(Alert).where(Alert.id.in_(ids)).order_by(Alert.event_time).limit(limit)
        )
    ).all()
    items: list[dict[str, Any]] = [
        {
            "kind": "alert",
            "id": str(a.id),
            "time": a.event_time.isoformat(),
            "time_raw": a.event_time_raw,
            "source_timezone": _tz(a.event_time_raw),
            "source": f"{a.source_vendor}/{a.source_product}",
            "source_ref": a.source_ref,
            "severity": a.severity,
            "source_severity": a.source_severity,
            "title": a.title,
            "rule_id": a.rule_id,
            "status": a.status,
            "asset": a.asset,
            "entities": a.entities,
            "mitre_techniques": a.mitre_techniques,
            "seed": a.id in set(seed.alert_ids),
        }
        for a in alerts
    ]
    if include_analyst and seed.investigation_id:
        for e in (
            await db.scalars(
                select(InvestigationEntry).where(
                    InvestigationEntry.investigation_id == seed.investigation_id,
                    InvestigationEntry.kind.notin_(["copilot_question", "copilot_answer"]),
                )
            )
        ).all():
            items.append(
                {
                    "kind": "analyst",
                    "id": str(e.id),
                    "time": e.created_at.isoformat(),
                    "action": e.kind,
                    "body": (e.body or "")[:500],
                    "author_id": str(e.author_id) if e.author_id else None,
                }
            )
    items.sort(key=lambda i: i["time"])
    return {
        "seed": {"kind": seed.kind, "label": seed.label},
        "window": {
            "start": seed.start.isoformat() if seed.start else None,
            "end": seed.end.isoformat() if seed.end else None,
        },
        "items": items,
        "truncated": len(ids) > limit,
    }
