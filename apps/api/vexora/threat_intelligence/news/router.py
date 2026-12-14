"""Cyber news API: recent items (flagged when they name a CVE present here) and settings."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import ValidationError
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.threat_intelligence.news import service
from vexora.threat_intelligence.news.models import NewsItem

router = APIRouter(prefix="/news", tags=["news"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("threat_intel.read")
MANAGE = require_permission("settings.manage")


async def _active_cves(db: AsyncSession, cves: set[str]) -> dict[str, int]:
    """CVE -> number of assets with an active finding, for the CVEs asked about."""
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding as F

    if not cves:
        return {}
    rows = await db.execute(
        select(F.cve, func.count(func.distinct(F.asset)))
        .where(F.status == "active", F.cve.in_(sorted(cves)))
        .group_by(F.cve)
    )
    return {c: int(n) for c, n in rows.all()}


@router.get("")
async def list_news(
    db: DB,
    auth: AuthContext = Depends(READ),
    days: int = Query(7, ge=1, le=30),
    q: str | None = Query(None, max_length=200),
    source: str | None = Query(None, max_length=32),
    relevant: bool = False,
) -> dict[str, Any]:
    stmt = select(NewsItem).where(NewsItem.published_at >= utcnow() - timedelta(days=days))
    if source:
        stmt = stmt.where(NewsItem.source == source)
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(or_(NewsItem.title.ilike(like), NewsItem.summary.ilike(like)))
    rows = (await db.scalars(stmt.order_by(NewsItem.published_at.desc()).limit(300))).all()
    hits = await _active_cves(db, {c for r in rows for c in r.cves})
    items = []
    for r in rows:
        affected = {c: hits[c] for c in r.cves if c in hits}
        if relevant and not affected:
            continue
        items.append(
            {
                "id": str(r.id),
                "source": r.source,
                "source_name": service.SOURCES.get(r.source, {}).get("name", r.source),
                "title": r.title,
                "url": r.url,
                "summary": r.summary,
                "cves": r.cves,
                "affects": affected,  # CVE -> assets with an active finding
                "published_at": r.published_at,
            }
        )
    cfg = await service.load(db)
    from vexora.core.settings.models import SystemSetting

    state = await db.get(SystemSetting, service.STATE_KEY)
    return {
        "enabled": cfg.enabled,
        "last_fetch": (state.value or {}).get("last_fetch") if state else None,
        "last_result": (state.value or {}).get("result") if state else None,
        "items": items[:150],
    }


@router.get("/settings")
async def get_settings(db: DB, auth: AuthContext = Depends(READ)) -> dict[str, Any]:
    cfg = await service.load(db)
    return {
        **cfg.model_dump(),
        "available": [{"key": k, **v} for k, v in service.SOURCES.items()],
    }


@router.put("/settings")
async def put_settings(
    body: dict[str, Any], db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    from vexora.core.settings.models import SystemSetting

    try:
        cfg = service.NewsSettings.model_validate(body)
    except ValidationError as exc:
        raise ValidationFailed(
            "Invalid settings", details={"problems": [e["msg"] for e in exc.errors()]}
        ) from exc
    unknown = sorted(set(cfg.sources) - set(service.SOURCES))
    if unknown:
        raise ValidationFailed("Unknown news sources", details={"problems": unknown})
    value = cfg.model_dump()
    row = await db.get(SystemSetting, service.SETTINGS_KEY)
    if row is None:
        db.add(
            SystemSetting(key=service.SETTINGS_KEY, value=value, updated_by_id=auth.actor.user_id)
        )
    else:
        row.value, row.updated_by_id = value, auth.actor.user_id
    audit.record(
        db,
        category="settings",
        action="news.settings_update",
        actor=auth.actor,
        resource_type="news_settings",
        resource_id=service.SETTINGS_KEY,
        details=value,
    )
    await db.commit()
    return value


@router.post("/refresh")
async def refresh(db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Fetch the enabled sources now (requires the feature to be enabled)."""
    cfg = await service.load(db)
    if not cfg.enabled:
        raise ValidationFailed("Enable cyber news first (it needs outbound HTTPS).")
    result = await service.fetch(db, cfg.sources)
    audit.record(
        db,
        category="settings",
        action="news.refresh",
        actor=auth.actor,
        resource_type="news_settings",
        resource_id=service.SETTINGS_KEY,
        details={"result": result},
    )
    await db.commit()
    return result
