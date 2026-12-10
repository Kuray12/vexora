from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.correlation.models import Entity
from vexora.threat_intelligence.threat_intel import sources  # noqa: F401  (registers TI vendors)
from vexora.threat_intelligence.threat_intel.models import INDICATOR_TYPES, Indicator
from vexora.threat_intelligence.threat_intel.service import entity_match_condition

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])
DB = Annotated[AsyncSession, Depends(get_db)]


def _ind(i: Indicator, source: str | None) -> dict[str, Any]:
    return {
        "id": i.id,
        "type": i.type,
        "value": i.value,
        "threat": i.threat,
        "tags": i.tags,
        "confidence": i.confidence,
        "tlp": i.tlp,
        "description": i.description,
        "source_ref": i.source_ref,
        "first_seen": i.first_seen,
        "last_seen": i.last_seen,
        "expires_at": i.expires_at,
        "source": source,
        "connector_id": i.connector_id,
    }


@router.get("/indicators", response_model=Page[dict[str, Any]])
async def list_indicators(
    db: DB,
    _: AuthContext = Depends(require_permission("threat_intel.read")),
    pg: PageParams = Depends(page_params),
    q: Annotated[str | None, Query(max_length=300)] = None,
    type_: Annotated[str | None, Query(alias="type")] = None,
    source_id: uuid.UUID | None = None,
    active_only: bool = True,
) -> Page[dict[str, Any]]:
    stmt = select(Indicator, Connector.name).join(Connector, Connector.id == Indicator.connector_id)
    if q:
        like = f"%{q.lower().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(or_(Indicator.key.like(like), func.lower(Indicator.threat).like(like)))
    if type_ in INDICATOR_TYPES:
        stmt = stmt.where(Indicator.type == type_)
    if source_id:
        stmt = stmt.where(Indicator.connector_id == source_id)
    if active_only:
        stmt = stmt.where(or_(Indicator.expires_at.is_(None), Indicator.expires_at > utcnow()))
    total = await audit.count(db, stmt)
    rows = (
        await db.execute(
            stmt.order_by(Indicator.last_seen.desc().nulls_last(), Indicator.id)
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[_ind(i, n) for i, n in rows], total=total, page=pg.page, page_size=pg.page_size
    )


@router.get("/sightings", response_model=Page[dict[str, Any]])
async def sightings(
    db: DB,
    _: AuthContext = Depends(require_permission("threat_intel.read")),
    pg: PageParams = Depends(page_params),
) -> Page[dict[str, Any]]:
    """Indicators that equal an entity seen in ingested alerts."""
    now = utcnow()
    stmt = (
        select(Entity, Indicator, Connector.name)
        .join(Indicator, entity_match_condition(Entity.type, Entity.key))
        .join(Connector, Connector.id == Indicator.connector_id)
        .where(or_(Indicator.expires_at.is_(None), Indicator.expires_at > now))
    )
    total = await audit.count(db, stmt)
    rows = (
        await db.execute(
            stmt.order_by(Entity.last_seen.desc(), Indicator.id)
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            {
                "entity": {
                    "id": e.id,
                    "type": e.type,
                    "value": e.value,
                    "alert_count": e.alert_count,
                    "first_seen": e.first_seen,
                    "last_seen": e.last_seen,
                },
                "indicator": _ind(i, n),
            }
            for e, i, n in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/stats")
async def stats(
    db: DB, _: AuthContext = Depends(require_permission("threat_intel.read"))
) -> dict[str, Any]:
    now = utcnow()
    active = or_(Indicator.expires_at.is_(None), Indicator.expires_at > now)
    by_type = dict(
        (
            await db.execute(
                select(Indicator.type, func.count()).where(active).group_by(Indicator.type)
            )
        ).all()
    )
    by_source = (
        await db.execute(
            select(Connector.id, Connector.name, Connector.product, func.count())
            .join(Indicator, Indicator.connector_id == Connector.id)
            .where(active)
            .group_by(Connector.id)
        )
    ).all()
    sighted = await db.scalar(
        select(func.count(func.distinct(Entity.id)))
        .select_from(Entity)
        .join(Indicator, entity_match_condition(Entity.type, Entity.key))
        .where(active)
    )
    sources_n = await db.scalar(
        select(func.count())
        .select_from(Connector)
        .where(Connector.kind == "threat_intel", Connector.enabled.is_(True))
    )
    return {
        "by_type": {t: int(by_type.get(t, 0)) for t in INDICATOR_TYPES},
        "total": int(sum(by_type.values())),
        "sighted_entities": int(sighted or 0),
        "enabled_sources": int(sources_n or 0),
        "by_source": [
            {"id": i, "name": n, "product": p, "indicators": int(c)} for i, n, p, c in by_source
        ],
        "as_of": datetime.now().astimezone().isoformat(),
    }
