"""Evidence packs for agent reasoning, built only from ingested data.

Items get short ids (A1, A2, ...) that the model must cite; ``ids`` maps them
back to alert UUIDs so citations can be verified after the call.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.soc_operations.alerts.models import Alert

RAW_EXCERPT_CHARS = 4000
CORRELATION_TYPES = ("host", "user", "ip", "domain", "url", "file_hash", "process")


@dataclass
class EvidencePack:
    items: list[dict[str, Any]] = field(default_factory=list)
    ids: dict[str, uuid.UUID] = field(default_factory=dict)  # "A1" -> alert id
    history: list[dict[str, Any]] = field(default_factory=list)
    sensitive: list[tuple[str, str]] = field(default_factory=list)
    primary_ids: list[str] = field(default_factory=list)
    ti_matches: list[dict[str, Any]] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.items

    def as_payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {"alerts": self.items, "entity_history_7d": self.history}
        if self.ti_matches:
            out["threat_intel_matches"] = self.ti_matches
        return out


def _raw_excerpt(a: Alert) -> str:
    raw = a.raw or {}
    if a.source_vendor == "wazuh" and raw.get("full_log"):
        parts = {
            "full_log": raw.get("full_log"),
            "data": raw.get("data"),
            "location": raw.get("location"),
        }
        text = json.dumps(parts, ensure_ascii=False, default=str)
    else:
        text = json.dumps(raw, ensure_ascii=False, default=str)
    return text[:RAW_EXCERPT_CHARS] + (" …[truncated]" if len(text) > RAW_EXCERPT_CHARS else "")


def _item(eid: str, a: Alert, role: str, with_raw: bool) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": eid,
        "role": role,  # primary = the alert under analysis; related = shares an entity
        "time": a.event_time.isoformat(),
        "source": f"{a.source_vendor}/{a.source_product}",
        "severity": a.severity,
        "source_severity": a.source_severity,
        "title": a.title,
        "rule_id": a.rule_id,
        "rule_groups": a.rule_groups,
        "category": a.category,
        "signals": a.signals,
        "mitre_techniques": a.mitre_techniques,
        "mitre_tactics": a.mitre_tactics,
        "entities": a.entities,
        "asset": a.asset,
    }
    if with_raw:
        d["raw_excerpt"] = _raw_excerpt(a)
    return d


async def build(
    db: AsyncSession,
    *,
    run_id: uuid.UUID | None,
    trigger: dict[str, Any],
    related_limit: int = 0,
    window: timedelta = timedelta(hours=24),
    alert_ids: list[uuid.UUID] | None = None,
    primary_limit: int = 5,
) -> EvidencePack:
    pack = EvidencePack()
    primary: list[Alert] = []
    if alert_ids:
        primary = list(
            (
                await db.scalars(
                    select(Alert)
                    .where(Alert.id.in_(alert_ids))
                    .order_by(Alert.event_time)
                    .limit(primary_limit)
                )
            ).all()
        )
    elif run_id is not None:
        primary = list(
            (
                await db.scalars(
                    select(Alert)
                    .where(Alert.orchestration_run_id == run_id)
                    .order_by(Alert.event_time)
                    .limit(5)
                )
            ).all()
        )
    entities = [e for a in primary for e in a.entities] or list(trigger.get("entities") or [])
    entities = [e for e in entities if e.get("type") in CORRELATION_TYPES and e.get("value")]
    entities = list({(e["type"], e["value"]): e for e in entities}.values())[:10]
    for e in entities:
        pack.sensitive.append((e["type"], e["value"]))
    for a in primary:
        eid = f"A{len(pack.items) + 1}"
        pack.items.append(_item(eid, a, "primary", with_raw=True))
        pack.ids[eid] = a.id
        pack.primary_ids.append(eid)
        if a.asset:
            pack.sensitive.append(("host", a.asset))

    if entities and related_limit > 0:
        center = primary[0].event_time if primary else None
        conds = [
            Alert.entities.contains([{"type": e["type"], "value": e["value"]}]) for e in entities
        ]
        stmt = select(Alert).where(
            or_(*conds), Alert.id.notin_([a.id for a in primary] or [uuid.uuid4()])
        )
        if center is not None:
            stmt = stmt.where(Alert.event_time.between(center - window, center + window))
        for a in (
            await db.scalars(stmt.order_by(Alert.event_time.desc()).limit(related_limit))
        ).all():
            eid = f"A{len(pack.items) + 1}"
            pack.items.append(_item(eid, a, "related", with_raw=False))
            pack.ids[eid] = a.id
            for e in a.entities:
                if e.get("type") in CORRELATION_TYPES:
                    pack.sensitive.append((e["type"], e["value"]))
        pack.items.sort(key=lambda i: i["time"])

    if entities:
        since = (primary[0].event_time if primary else func.now()) - timedelta(days=7)
        for e in entities[:6]:
            match = Alert.entities.contains([{"type": e["type"], "value": e["value"]}])
            row = (
                await db.execute(
                    select(
                        func.count(),
                        func.count(func.distinct(Alert.rule_id)),
                        func.min(Alert.event_time),
                    ).where(match, Alert.event_time >= since)
                )
            ).one()
            same_rule = 0
            if primary and primary[0].rule_id:
                same_rule = int(
                    await db.scalar(
                        select(func.count()).where(
                            match, Alert.event_time >= since, Alert.rule_id == primary[0].rule_id
                        )
                    )
                    or 0
                )
            pack.history.append(
                {
                    "entity": f"{e['type']}={e['value']}",
                    "alerts_7d": int(row[0]),
                    "distinct_rules_7d": int(row[1]),
                    "same_rule_as_primary_7d": same_rule,
                    "first_seen_7d": row[2].isoformat() if row[2] else None,
                }
            )
    if primary:
        from vexora.threat_intelligence.threat_intel.service import matches_for

        ents = [e for a in primary for e in a.entities] + [
            {"type": "host", "value": a.asset} for a in primary if a.asset
        ]
        for m in await matches_for(db, ents):
            i = m["indicator"]
            pack.ti_matches.append(
                {
                    "indicator_type": i["type"],
                    "value": i["value"],
                    "threat": i["threat"],
                    "tags": i["tags"][:10],
                    "confidence": i["confidence"],
                    "source": m["source"]["name"],
                    "last_seen": i["last_seen"].isoformat() if i["last_seen"] else None,
                }
            )
    return pack


def verify_citations(ids: list[str], pack: EvidencePack) -> tuple[list[str], list[str]]:
    """Split cited ids into (valid, invalid)."""
    valid = [i for i in ids if i in pack.ids]
    return valid, [i for i in ids if i not in pack.ids]
