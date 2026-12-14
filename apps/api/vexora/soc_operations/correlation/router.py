from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, PermissionDenied
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_any_permission, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import graph
from vexora.soc_operations.correlation.models import ENTITY_TYPES, AlertEntity, Entity

router = APIRouter(prefix="/correlation", tags=["correlation"])
DB = Annotated[AsyncSession, Depends(get_db)]
Hours = Annotated[int, Query(ge=1, le=24 * 30)]


async def _seed(
    db: AsyncSession,
    auth: AuthContext,
    investigation_id: uuid.UUID | None,
    alert_id: uuid.UUID | None,
    entity_id: uuid.UUID | None,
    hours: int,
) -> graph.Seed:
    if investigation_id and "investigation.read" not in auth.permissions:
        raise PermissionDenied("Viewing an investigation requires investigation.read.")
    return await graph.resolve_seed(
        db, investigation_id=investigation_id, alert_id=alert_id, entity_id=entity_id, hours=hours
    )


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


class _SafeWriter:
    """CSV writer that neutralises spreadsheet formulas in SIEM-controlled text (CWE-1236)."""

    def __init__(self, w: Any) -> None:
        self._w = w

    def writerow(self, row: list[Any]) -> None:
        self._w.writerow(
            [f"'{v}" if isinstance(v, str) and v.startswith(_FORMULA_START) else v for v in row]
        )


@router.get("/graph")
async def get_graph(
    db: DB,
    auth: AuthContext = Depends(require_permission("attack_graph.read")),
    investigation_id: uuid.UUID | None = None,
    alert_id: uuid.UUID | None = None,
    entity_id: uuid.UUID | None = None,
    hours: Hours = 24,
    hops: Annotated[int, Query(ge=1, le=2)] = 1,
) -> dict[str, Any]:
    seed = await _seed(db, auth, investigation_id, alert_id, entity_id, hours)
    return await graph.build_graph(db, seed, hops=hops)


@router.get("/timeline")
async def get_timeline(
    db: DB,
    auth: AuthContext = Depends(require_permission("timeline.read")),
    investigation_id: uuid.UUID | None = None,
    alert_id: uuid.UUID | None = None,
    entity_id: uuid.UUID | None = None,
    hours: Hours = 24,
    include_analyst: bool = True,
) -> dict[str, Any]:
    seed = await _seed(db, auth, investigation_id, alert_id, entity_id, hours)
    return await graph.build_timeline(db, seed, include_analyst=include_analyst)


@router.get("/export")
async def export(
    db: DB,
    auth: AuthContext = Depends(require_any_permission("attack_graph.export", "timeline.export")),
    what: Literal["graph", "timeline"] = "timeline",
    fmt: Annotated[Literal["json", "csv"], Query(alias="format")] = "json",
    investigation_id: uuid.UUID | None = None,
    alert_id: uuid.UUID | None = None,
    entity_id: uuid.UUID | None = None,
    hours: Hours = 24,
    hops: Annotated[int, Query(ge=1, le=2)] = 1,
) -> Response:
    needed = "attack_graph.export" if what == "graph" else "timeline.export"
    if needed not in auth.permissions:
        raise PermissionDenied(f"Exporting requires {needed}.")
    seed = await _seed(db, auth, investigation_id, alert_id, entity_id, hours)
    data = (
        await graph.build_graph(db, seed, hops=hops)
        if what == "graph"
        else await graph.build_timeline(db, seed)
    )
    await audit.record_now(
        category="investigations",
        action=f"{what}.export",
        actor=auth.actor,
        details={"seed": data["seed"], "format": fmt},
    )
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    if fmt == "json" or what == "graph":
        body = json.dumps({"exported_at": utcnow().isoformat(), **data}, indent=2, default=str)
        return Response(
            body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="vexora-{what}-{stamp}.json"'},
        )
    buf = io.StringIO()
    w = _SafeWriter(csv.writer(buf))
    w.writerow(
        [
            "time_utc",
            "source_time",
            "source_timezone",
            "kind",
            "severity",
            "title_or_action",
            "rule_id",
            "asset",
            "source",
            "source_ref",
            "status",
            "entities",
        ]
    )
    for i in data["items"]:
        if i["kind"] == "alert":
            w.writerow(
                [
                    i["time"],
                    i["time_raw"] or "",
                    i["source_timezone"] or "",
                    "alert",
                    i["severity"],
                    i["title"],
                    i["rule_id"] or "",
                    i["asset"] or "",
                    i["source"],
                    i["source_ref"],
                    i["status"],
                    "; ".join(f"{e['type']}={e['value']}" for e in i["entities"]),
                ]
            )
        else:
            w.writerow(
                [
                    i["time"],
                    "",
                    "",
                    "analyst",
                    "",
                    f"{i['action']}: {i['body']}",
                    "",
                    "",
                    "VEXORA",
                    "",
                    "",
                    "",
                ]
            )
    return Response(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="vexora-timeline-{stamp}.csv"'},
    )


@router.get("/entities")
async def search_entities(
    db: DB,
    _: AuthContext = Depends(require_any_permission("attack_graph.read", "timeline.read")),
    q: Annotated[str | None, Query(max_length=200)] = None,
    type_: Annotated[str | None, Query(alias="type")] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> list[dict[str, Any]]:
    stmt = select(Entity)
    if q:
        like = f"%{q.lower().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(Entity.key.like(like))
    if type_ in ENTITY_TYPES:
        stmt = stmt.where(Entity.type == type_)
    rows = (await db.scalars(stmt.order_by(Entity.last_seen.desc()).limit(limit))).all()
    return [_entity(e) for e in rows]


def _entity(e: Entity) -> dict[str, Any]:
    return {
        "id": e.id,
        "type": e.type,
        "value": e.value,
        "alert_count": e.alert_count,
        "first_seen": e.first_seen,
        "last_seen": e.last_seen,
    }


@router.get("/entities/{entity_id}")
async def entity_profile(
    entity_id: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_any_permission("attack_graph.read", "timeline.read")),
) -> dict[str, Any]:
    e = await db.get(Entity, entity_id)
    if e is None:
        raise NotFound("Entity not found.")
    alert_ids = select(AlertEntity.alert_id).where(AlertEntity.entity_id == e.id)
    rules = (
        await db.execute(
            select(Alert.rule_id, func.max(Alert.title), func.count())
            .where(Alert.id.in_(alert_ids))
            .group_by(Alert.rule_id)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    by_sev = dict(
        (
            await db.execute(
                select(Alert.severity, func.count())
                .where(Alert.id.in_(alert_ids))
                .group_by(Alert.severity)
            )
        ).all()
    )
    co = (
        await db.execute(
            select(Entity, func.count())
            .join(AlertEntity, AlertEntity.entity_id == Entity.id)
            .where(AlertEntity.alert_id.in_(alert_ids), Entity.id != e.id)
            .group_by(Entity.id)
            .order_by(func.count().desc())
            .limit(15)
        )
    ).all()
    unresolved = await db.scalar(
        select(func.count())
        .select_from(Alert)
        .where(
            Alert.id.in_(alert_ids),
            or_(Alert.status == "new", Alert.status == "investigating", Alert.status == "triaged"),
        )
    )
    ti = None
    reputation = None
    virustotal = None
    if "threat_intel.read" in auth.permissions:
        from vexora.threat_intelligence.threat_intel.service import matches_for, virustotal_for

        ti = await matches_for(db, [{"type": e.type, "value": e.value}])
        virustotal = await virustotal_for(db, [{"type": e.type, "value": e.value}])
        if e.type == "ip":
            from vexora.threat_intelligence.threat_intel.service import reputation_for

            reputation = await reputation_for(db, [e.value])
    return {
        **_entity(e),
        "threat_intel": ti,
        "ip_reputation": reputation,
        "virustotal": virustotal,
        "by_severity": {k: int(v) for k, v in by_sev.items()},
        "unresolved_alerts": int(unresolved or 0),
        "top_rules": [{"rule_id": r, "title": t, "alerts": int(n)} for r, t, n in rules],
        "co_occurring": [{**_entity(x), "shared_alerts": int(n)} for x, n in co],
    }
