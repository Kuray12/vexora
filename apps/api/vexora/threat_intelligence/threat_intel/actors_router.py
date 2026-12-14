"""Threat actors, campaigns and malware as published by TI sources (OpenCTI)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Text, and_, cast, func, or_, select, true, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.correlation.models import Entity
from vexora.threat_intelligence.threat_intel.models import (
    ACTOR_KINDS,
    ActorRelation,
    AttackTechnique,
    Indicator,
    IndicatorActor,
    ThreatActor,
)
from vexora.threat_intelligence.threat_intel.service import entity_match_condition

router = APIRouter(prefix="/threat-intel/actors", tags=["threat-intel"])
DB = Annotated[AsyncSession, Depends(get_db)]
Kind = Literal["intrusion_set", "threat_actor", "campaign", "malware"]


def _active() -> Any:
    return or_(Indicator.expires_at.is_(None), Indicator.expires_at > utcnow())


def sightings_subquery() -> Any:
    """(connector_id, actor_ref) -> distinct entities from our alerts matching attributed IOCs."""
    return (
        select(
            IndicatorActor.connector_id.label("cid"),
            IndicatorActor.actor_ref.label("ref"),
            func.count(func.distinct(Entity.id)).label("entities"),
        )
        .join(
            Indicator,
            and_(
                Indicator.connector_id == IndicatorActor.connector_id,
                Indicator.source_ref == IndicatorActor.indicator_ref,
            ),
        )
        .join(Entity, entity_match_condition(Entity.type, Entity.key))
        .where(_active())
        .group_by(IndicatorActor.connector_id, IndicatorActor.actor_ref)
        .subquery()
    )


def _summary(a: ThreatActor, source: str) -> dict[str, Any]:
    return {
        "id": a.id,
        "kind": a.kind,
        "name": a.name,
        "aliases": a.aliases,
        "first_seen": a.first_seen,
        "last_seen": a.last_seen,
        "confidence": a.confidence,
        "tlp": a.tlp,
        "labels": a.labels,
        "source": source,
        "source_updated_at": a.source_updated_at,
    }


@router.get("", response_model=Page[dict[str, Any]])
async def list_actors(
    db: DB,
    _: AuthContext = Depends(require_permission("threat_intel.read")),
    pg: PageParams = Depends(page_params),
    kind: Kind | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    sighted: bool = False,
    target: Annotated[str | None, Query(max_length=300)] = None,
    technique: Annotated[str | None, Query(pattern=r"^T\d{4}(\.\d{3})?$")] = None,
) -> Page[dict[str, Any]]:
    sight = sightings_subquery()
    tech = (
        select(
            ActorRelation.connector_id.label("cid"),
            ActorRelation.actor_ref.label("ref"),
            func.count().label("n"),
        )
        .where(ActorRelation.target_kind == "technique")
        .group_by(ActorRelation.connector_id, ActorRelation.actor_ref)
        .subquery()
    )
    inds = (
        select(
            IndicatorActor.connector_id.label("cid"),
            IndicatorActor.actor_ref.label("ref"),
            func.count().label("n"),
        )
        .group_by(IndicatorActor.connector_id, IndicatorActor.actor_ref)
        .subquery()
    )
    sighted_n = func.coalesce(sight.c.entities, 0)
    stmt = (
        select(
            ThreatActor,
            Connector.name,
            sighted_n.label("sighted"),
            func.coalesce(tech.c.n, 0).label("techniques"),
            func.coalesce(inds.c.n, 0).label("indicators"),
        )
        .join(Connector, Connector.id == ThreatActor.connector_id)
        .outerjoin(
            sight,
            and_(sight.c.cid == ThreatActor.connector_id, sight.c.ref == ThreatActor.source_ref),
        )
        .outerjoin(
            tech, and_(tech.c.cid == ThreatActor.connector_id, tech.c.ref == ThreatActor.source_ref)
        )
        .outerjoin(
            inds, and_(inds.c.cid == ThreatActor.connector_id, inds.c.ref == ThreatActor.source_ref)
        )
    )
    if kind:
        stmt = stmt.where(ThreatActor.kind == kind)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(ThreatActor.name).like(like),
                func.lower(cast(ThreatActor.aliases, Text)).like(like),
            )
        )
    if sighted:
        stmt = stmt.where(sighted_n > 0)
    for kind_, value in (("target", target), ("technique", technique)):
        if value:
            rel = ActorRelation
            stmt = stmt.where(
                select(rel.actor_ref)
                .where(
                    rel.connector_id == ThreatActor.connector_id,
                    rel.actor_ref == ThreatActor.source_ref,
                    rel.value == value,
                    rel.target_kind == "technique"
                    if kind_ == "technique"
                    else rel.rel == "targets",
                )
                .exists()
            )
    total = await audit.count(db, stmt)
    rows = (
        await db.execute(
            stmt.order_by(
                sighted_n.desc(),
                ThreatActor.last_seen.desc().nulls_last(),
                ThreatActor.name,
            )
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    targets = await _targets(db, [(a.connector_id, a.source_ref) for a, *_ in rows])
    return Page(
        items=[
            {
                **_summary(a, src),
                "sighted_entities": int(s),
                "techniques": int(t),
                "indicators": int(i),
                "targets": targets.get((a.connector_id, a.source_ref), {}),
            }
            for a, src, s, t, i in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


async def _targets(
    db: AsyncSession, keys: list[tuple[uuid.UUID, str]]
) -> dict[tuple[uuid.UUID, str], dict[str, list[str]]]:
    if not keys:
        return {}
    rows = (
        await db.execute(
            select(
                ActorRelation.connector_id,
                ActorRelation.actor_ref,
                ActorRelation.target_kind,
                ActorRelation.value,
            )
            .where(
                ActorRelation.rel == "targets",
                tuple_(ActorRelation.connector_id, ActorRelation.actor_ref).in_(keys),
            )
            .order_by(ActorRelation.value)
        )
    ).all()
    out: dict[tuple[uuid.UUID, str], dict[str, list[str]]] = {}
    for cid, ref, k, v in rows:
        out.setdefault((cid, ref), {}).setdefault(k, []).append(v)
    return out


@router.get("/facets")
async def facets(
    db: DB, _: AuthContext = Depends(require_permission("threat_intel.read"))
) -> dict[str, Any]:
    by_kind = dict(
        (await db.execute(select(ThreatActor.kind, func.count()).group_by(ThreatActor.kind))).all()
    )
    sight = sightings_subquery()
    sighted = await db.scalar(select(func.count()).select_from(sight))
    top_targets = (
        await db.execute(
            select(ActorRelation.target_kind, ActorRelation.value, func.count())
            .where(ActorRelation.rel == "targets")
            .group_by(ActorRelation.target_kind, ActorRelation.value)
            .order_by(func.count().desc())
            .limit(60)
        )
    ).all()
    return {
        "by_kind": {k: int(by_kind.get(k, 0)) for k in ACTOR_KINDS},
        "sighted": int(sighted or 0),
        "targets": [{"kind": k, "value": v, "actors": int(n)} for k, v, n in top_targets],
    }


@router.get("/{actor_id}")
async def get_actor(
    actor_id: uuid.UUID,
    db: DB,
    _: AuthContext = Depends(require_permission("threat_intel.read")),
) -> dict[str, Any]:
    row = (
        await db.execute(
            select(ThreatActor, Connector.name)
            .join(Connector, Connector.id == ThreatActor.connector_id)
            .where(ThreatActor.id == actor_id)
        )
    ).first()
    if row is None:
        raise NotFound("Threat actor not found")
    a, src = row
    techniques = (
        await db.execute(
            select(ActorRelation.value, AttackTechnique.name, AttackTechnique.tactics)
            .outerjoin(AttackTechnique, AttackTechnique.technique_id == ActorRelation.value)
            .where(
                ActorRelation.connector_id == a.connector_id,
                ActorRelation.actor_ref == a.source_ref,
                ActorRelation.target_kind == "technique",
            )
            .order_by(ActorRelation.value)
        )
    ).all()
    targets = (await _targets(db, [(a.connector_id, a.source_ref)])).get(
        (a.connector_id, a.source_ref), {}
    )
    indicators = await db.scalar(
        select(func.count())
        .select_from(IndicatorActor)
        .where(
            IndicatorActor.connector_id == a.connector_id, IndicatorActor.actor_ref == a.source_ref
        )
    )
    sightings = (
        await db.execute(
            select(Entity, Indicator)
            .join(Indicator, entity_match_condition(Entity.type, Entity.key))
            .join(
                IndicatorActor,
                and_(
                    IndicatorActor.connector_id == Indicator.connector_id,
                    IndicatorActor.indicator_ref == Indicator.source_ref,
                ),
            )
            .where(
                IndicatorActor.connector_id == a.connector_id,
                IndicatorActor.actor_ref == a.source_ref,
                _active(),
            )
            .order_by(Entity.last_seen.desc())
            .limit(50)
        )
    ).all()
    observed = await _observed_techniques(db, [t for t, *_ in techniques])
    return {
        **_summary(a, src),
        "description": a.description,
        "external_refs": a.external_refs,
        "attrs": a.attrs,
        "indicators": int(indicators or 0),
        "targets": targets,
        "techniques": [
            {
                "id": t,
                "name": n if n and n != t else None,
                "tactics": tac or [],
                "observed_in_alerts": observed.get(t, 0),
            }
            for t, n, tac in techniques
        ],
        "sightings": [
            {
                "entity": {
                    "id": e.id,
                    "type": e.type,
                    "value": e.value,
                    "alert_count": e.alert_count,
                    "last_seen": e.last_seen,
                },
                "indicator": {"id": i.id, "type": i.type, "value": i.value, "threat": i.threat},
            }
            for e, i in sightings
        ],
    }


async def _observed_techniques(db: AsyncSession, ids: list[str]) -> dict[str, int]:
    """Alerts in the last 90 days tagged with these techniques (or a sub-technique of them)."""
    if not ids:
        return {}
    from vexora.soc_operations.alerts.models import Alert

    t = func.jsonb_array_elements_text(Alert.mitre_techniques).table_valued("value").alias("t")
    base = func.split_part(t.c.value, ".", 1)
    rows = (
        await db.execute(
            select(t.c.value, base, func.count())
            .select_from(Alert)
            .join(t, true())
            .where(Alert.event_time >= utcnow() - timedelta(days=90))
            .group_by(t.c.value, base)
        )
    ).all()
    out: dict[str, int] = {}
    wanted = set(ids)
    for full, parent, n in rows:
        for k in {full, parent}:
            if k in wanted:
                out[k] = out.get(k, 0) + int(n)
    return out
