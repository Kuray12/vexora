"""Brand monitoring API: monitored brands and the lookalike domains found for them."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.threat_intelligence.brand import lookalike as lk
from vexora.threat_intelligence.brand import service
from vexora.threat_intelligence.brand.models import BrandLookalike, BrandMonitor

router = APIRouter(prefix="/brand", tags=["brand-monitoring"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("threat_intel.read")
MANAGE = require_permission("brand_monitoring.manage")
MAX_MONITORS = 20


def _domain(v: str) -> str:
    v = v.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    v = v.removeprefix("www.").rstrip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"'{v}' is not a valid domain") from exc
    if not lk.valid_domain(v):
        raise ValueError(f"'{v}' is not a valid domain")
    return v


def _domains(v: list[str]) -> list[str]:
    return sorted({_domain(d) for d in v})


def _keywords(v: list[str]) -> list[str]:
    out = sorted({k.strip().lower() for k in v if k.strip()})
    for k in out:
        if len(k) < 4 or len(k) > 40 or not k.replace("-", "").isalnum():
            raise ValueError(f"keyword '{k}': 4-40 letters, digits or hyphens")
    return out


class MonitorIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)
    domains: list[str] = Field(min_length=1, max_length=10)
    keywords: list[str] = Field(default_factory=list, max_length=10)
    enabled: bool = True

    @field_validator("domains")
    @classmethod
    def _d(cls, v: list[str]) -> list[str]:
        return _domains(v)

    @field_validator("keywords")
    @classmethod
    def _k(cls, v: list[str]) -> list[str]:
        return _keywords(v)


class MonitorPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=120)
    domains: list[str] | None = Field(default=None, min_length=1, max_length=10)
    keywords: list[str] | None = Field(default=None, max_length=10)
    enabled: bool | None = None

    @field_validator("domains")
    @classmethod
    def _d(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _domains(v)

    @field_validator("keywords")
    @classmethod
    def _k(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _keywords(v)


def _monitor(m: BrandMonitor, counts: dict[str, int] | None = None) -> dict[str, Any]:
    return {
        "id": m.id,
        "name": m.name,
        "domains": m.domains,
        "keywords": m.keywords,
        "enabled": m.enabled,
        "last_scan_at": m.last_scan_at,
        "last_scan": m.last_scan,
        "last_ct_at": m.last_ct_at,
        "last_ct": m.last_ct,
        "scan_pending": m.enabled and m.last_scan_at is None,
        "counts": counts or {},
        "created_at": m.created_at,
    }


def _row(r: BrandLookalike) -> dict[str, Any]:
    return {
        "id": r.id,
        "monitor_id": r.monitor_id,
        "domain": r.domain,
        "display": r.display,
        "defanged": lk.defang(r.display or r.domain),
        "technique": r.technique,
        "source": r.source,
        "imitates": r.imitates,
        "first_seen_at": r.first_seen_at,
        "last_checked_at": r.last_checked_at,
        "next_check_at": r.next_check_at,
        "registered": r.registered,
        "a_records": r.a_records,
        "mx_records": r.mx_records,
        "ns_records": r.ns_records,
        "web_state": r.web_state,
        "web_state_label": service.STATES.get(r.web_state, r.web_state),
        "http_status": r.http_status,
        "http_url": r.http_url,
        "http_error": r.http_error,
        "final_url": r.final_url,
        "title": r.title,
        "registered_at": r.registered_at,
        "expires_at": r.expires_at,
        "registrar": r.registrar,
        "registration_source": r.registration_source,
        "registration_error": r.registration_error,
        "cert_seen_at": r.cert_seen_at,
        "risk": r.risk,
        "risk_level": r.risk_level,
        "reasons": r.reasons,
        "history": r.history,
    }


async def _get_monitor(db: AsyncSession, mid: uuid.UUID) -> BrandMonitor:
    m = await db.get(BrandMonitor, mid)
    if m is None:
        raise NotFound("Brand not found")
    return m


async def _get_row(db: AsyncSession, rid: uuid.UUID) -> BrandLookalike:
    r = await db.get(BrandLookalike, rid)
    if r is None:
        raise NotFound("Lookalike domain not found")
    return r


@router.get("/monitors")
async def list_monitors(db: DB, _: AuthContext = Depends(READ)) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(
                BrandLookalike.monitor_id,
                func.count().filter(BrandLookalike.registered.is_(True)),
                func.count().filter(BrandLookalike.risk_level.in_(["high", "critical"])),
                func.count().filter(BrandLookalike.web_state == "live"),
            ).group_by(BrandLookalike.monitor_id)
        )
    ).all()
    counts = {m: {"registered": a, "high_risk": b, "live": c} for m, a, b, c in rows}
    monitors = (await db.scalars(select(BrandMonitor).order_by(BrandMonitor.name))).all()
    return [_monitor(m, counts.get(m.id)) for m in monitors]


@router.post("/monitors", status_code=201)
async def create_monitor(
    body: MonitorIn, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    if int(await db.scalar(select(func.count()).select_from(BrandMonitor)) or 0) >= MAX_MONITORS:
        raise ValidationFailed(f"At most {MAX_MONITORS} brands can be monitored.")
    if await db.scalar(select(BrandMonitor.id).where(BrandMonitor.name == body.name)):
        raise Conflict("A brand with this name already exists")
    m = BrandMonitor(id=uuid.uuid4(), **body.model_dump())
    db.add(m)
    audit.record(
        db,
        category="threat_intel",
        action="brand.monitor_create",
        actor=auth.actor,
        resource_type="brand_monitor",
        resource_id=m.id,
        details=body.model_dump(),
    )
    await db.commit()
    return _monitor(m)


@router.patch("/monitors/{mid}")
async def update_monitor(
    mid: uuid.UUID, body: MonitorPatch, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    m = await _get_monitor(db, mid)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(m, k, v)
    if "domains" in changes or "keywords" in changes:
        m.last_scan_at = m.last_ct_at = None  # new names: discover again
    audit.record(
        db,
        category="threat_intel",
        action="brand.monitor_update",
        actor=auth.actor,
        resource_type="brand_monitor",
        resource_id=m.id,
        details=changes,
    )
    await db.commit()
    return _monitor(m)


@router.delete("/monitors/{mid}", status_code=204)
async def delete_monitor(mid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> None:
    m = await _get_monitor(db, mid)
    audit.record(
        db,
        category="threat_intel",
        action="brand.monitor_delete",
        actor=auth.actor,
        resource_type="brand_monitor",
        resource_id=m.id,
        details={"name": m.name, "domains": m.domains},
    )
    await db.delete(m)
    await db.commit()


@router.post("/monitors/{mid}/scan", status_code=202)
async def scan_now(mid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Queue discovery and a CT search for the next worker pass (within about a minute)."""
    m = await _get_monitor(db, mid)
    m.last_scan_at = m.last_ct_at = None
    await db.commit()
    return _monitor(m)


@router.get("/lookalikes")
async def list_lookalikes(
    db: DB,
    _: AuthContext = Depends(READ),
    monitor_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    level: Annotated[list[str] | None, Query()] = None,
    state: Annotated[list[str] | None, Query()] = None,
    include_unregistered: bool = False,
    limit: Annotated[int, Query(ge=1, le=1000)] = 500,
) -> dict[str, Any]:
    stmt = select(BrandLookalike)
    if monitor_id:
        stmt = stmt.where(BrandLookalike.monitor_id == monitor_id)
    if not include_unregistered:
        stmt = stmt.where(BrandLookalike.registered.is_(True))
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(BrandLookalike.domain.ilike(like), BrandLookalike.title.ilike(like)))
    if level:
        stmt = stmt.where(BrandLookalike.risk_level.in_(level))
    if state:
        stmt = stmt.where(BrandLookalike.web_state.in_(state))
    rows = (
        await db.scalars(
            stmt.order_by(BrandLookalike.risk.desc(), BrandLookalike.first_seen_at.desc()).limit(
                limit
            )
        )
    ).all()
    base = select(BrandLookalike).where(BrandLookalike.registered.is_(True))
    if monitor_id:
        base = base.where(BrandLookalike.monitor_id == monitor_id)
    sub = base.subquery()
    now = utcnow()
    stats = (
        await db.execute(
            select(
                func.count(),
                func.count().filter(sub.c.first_seen_at >= now - timedelta(hours=24)),
                func.count().filter(sub.c.web_state == "live"),
                func.count().filter(func.jsonb_array_length(sub.c.mx_records) > 0),
                func.count().filter(sub.c.registered_at >= now - timedelta(days=30)),
                func.count().filter(sub.c.risk_level.in_(["high", "critical"])),
                func.max(sub.c.last_checked_at),
            )
        )
    ).one()
    return {
        "items": [_row(r) for r in rows],
        "stats": {
            "registered": stats[0],
            "new_24h": stats[1],
            "live": stats[2],
            "with_mx": stats[3],
            "registered_30d": stats[4],
            "high_risk": stats[5],
            "last_checked_at": stats[6],
        },
        "states": service.STATES,
        "checked_at": now,
    }


@router.post("/lookalikes/{rid}/check")
async def check_now(rid: uuid.UUID, db: DB, _: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Re-check one domain right now (DNS, web status, registration if due)."""
    row = await _get_row(db, rid)
    await service.check_rows(db, [row])
    return _row(row)
