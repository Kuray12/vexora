"""Asset inventory API: list, detail with history, create, edit, CSV import, discovery."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import String, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.soc_operations.assets import service
from vexora.soc_operations.assets.models import Asset

router = APIRouter(prefix="/assets", tags=["assets"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("assets.read")
MANAGE = require_permission("assets.manage")
Criticality = Literal["critical", "high", "medium", "low"]
Environment = Literal["production", "staging", "development", "test", "other"]
MAX_IMPORT_BYTES = 2 * 1024 * 1024


class AssetOut(BaseModel):
    id: uuid.UUID
    hostname: str
    ips: list[str]
    os: str | None
    criticality: str | None
    environment: str | None
    owner: str | None
    business_unit: str | None
    location: str | None
    tags: list[str]
    notes: str | None
    sources: dict[str, Any]
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    created_at: datetime
    updated_at: datetime
    alerts_30d: int = 0


def _out(a: Asset, alerts_30d: int = 0) -> AssetOut:
    return AssetOut(
        id=a.id,
        hostname=a.hostname,
        ips=list(a.ips or []),
        os=a.os,
        criticality=a.criticality,
        environment=a.environment,
        owner=a.owner,
        business_unit=a.business_unit,
        location=a.location,
        tags=list(a.tags or []),
        notes=a.notes,
        sources=dict(a.sources or {}),
        first_seen_at=a.first_seen_at,
        last_seen_at=a.last_seen_at,
        created_at=a.created_at,
        updated_at=a.updated_at,
        alerts_30d=alerts_30d,
    )


def _alert_match(a: Asset) -> Any:
    """SQL condition: alerts whose asset field names this asset."""
    from vexora.soc_operations.alerts.models import Alert

    names = {a.hostname, a.short_name, *(a.ips or [])}
    conds = [func.lower(Alert.asset).in_(names)]
    # '_' and '%' are LIKE wildcards and HOST_RE allows '_': escape so 'web_1' does not
    # also claim 'webx1.example' alerts.
    prefix = a.short_name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    conds.append(func.lower(Alert.asset).like(f"{prefix}.%", escape="\\"))
    return or_(*conds)


async def _alert_counts(db: AsyncSession, rows: list[Asset]) -> dict[uuid.UUID, int]:
    """Alerts in the last 30 days per asset (by host name, first label or IP)."""
    from vexora.soc_operations.alerts.models import Alert

    if not rows:
        return {}
    since = utcnow() - timedelta(days=30)
    counts = dict(
        (
            await db.execute(
                select(func.lower(Alert.asset), func.count())
                .where(Alert.event_time >= since, Alert.asset.is_not(None))
                .group_by(func.lower(Alert.asset))
            )
        ).all()
    )
    out: dict[uuid.UUID, int] = {}
    for a in rows:
        n = 0
        for name, c in counts.items():
            if (
                name in (a.hostname, a.short_name)
                or name in (a.ips or [])
                or name.startswith(a.short_name + ".")
            ):
                n += int(c)
        out[a.id] = n
    return out


@router.get("", response_model=Page[AssetOut])
async def list_assets(
    db: DB,
    _: AuthContext = Depends(READ),
    pg: PageParams = Depends(page_params),
    q: Annotated[str | None, Query(max_length=100)] = None,
    criticality: Annotated[list[str] | None, Query()] = None,
    environment: Annotated[list[str] | None, Query()] = None,
    unrated: bool = False,
    source: Literal["alerts", "velociraptor", "manual", "import"] | None = None,
    sort: Literal["hostname", "last_seen", "criticality"] = "criticality",
) -> Page[AssetOut]:
    stmt = select(Asset)
    if q:
        like = f"%{q.lower().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                Asset.hostname.ilike(like),
                Asset.owner.ilike(like),
                Asset.business_unit.ilike(like),
                Asset.os.ilike(like),
                Asset.ips.contains([q.strip()]),
                Asset.tags.contains([q.strip().lower()]),
            )
        )
    if criticality:
        stmt = stmt.where(Asset.criticality.in_(criticality))
    if unrated:
        stmt = stmt.where(Asset.criticality.is_(None))
    if environment:
        stmt = stmt.where(Asset.environment.in_(environment))
    if source:  # alerts | velociraptor | manual | import
        stmt = stmt.where(func.cast(Asset.sources, String).like(f'%"{source.replace("%", "")}%'))
    total = await audit.count(db, stmt)
    order: list[Any]
    if sort == "hostname":
        order = [Asset.hostname]
    elif sort == "last_seen":
        order = [Asset.last_seen_at.desc().nulls_last(), Asset.hostname]
    else:
        order = [
            case(
                {"critical": 0, "high": 1, "medium": 2, "low": 3},
                value=Asset.criticality,
                else_=4,
            ),
            Asset.last_seen_at.desc().nulls_last(),
            Asset.hostname,
        ]
    rows = list(
        (await db.scalars(stmt.order_by(*order).offset(pg.offset).limit(pg.page_size))).all()
    )
    counts = await _alert_counts(db, rows)
    return Page(
        items=[_out(a, counts.get(a.id, 0)) for a in rows],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/stats")
async def asset_stats(db: DB, _: AuthContext = Depends(READ)) -> dict[str, Any]:
    by_crit = dict(
        (
            await db.execute(select(Asset.criticality, func.count()).group_by(Asset.criticality))
        ).all()
    )
    stale_before = utcnow() - timedelta(days=7)
    total = int(sum(by_crit.values()))
    stale = int(
        await db.scalar(
            select(func.count()).select_from(Asset).where(Asset.last_seen_at < stale_before)
        )
        or 0
    )
    return {
        "total": total,
        "by_criticality": {
            k: int(by_crit.get(k, 0)) for k in ("critical", "high", "medium", "low")
        },
        "unrated": int(by_crit.get(None, 0)),
        "not_seen_7d": stale,
    }


class AssetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ips: list[str] | None = Field(default=None, max_length=service.MAX_IPS)
    os: str | None = Field(default=None, max_length=200)
    criticality: Criticality | None = None
    environment: Environment | None = None
    owner: str | None = Field(default=None, max_length=200)
    business_unit: str | None = Field(default=None, max_length=200)
    location: str | None = Field(default=None, max_length=200)
    tags: list[str] | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=4000)

    @field_validator("ips")
    @classmethod
    def _ips(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        v = [x.strip() for x in v if x.strip()]
        bad = [x for x in v if not service.is_ip(x)]
        if bad:
            raise ValueError(f"not an IP address: {', '.join(bad[:3])}")
        return list(dict.fromkeys(v))


class AssetCreate(AssetIn):
    hostname: str = Field(min_length=1, max_length=253)

    @field_validator("hostname")
    @classmethod
    def _host(cls, v: str) -> str:
        h = service.norm_host(v)
        if h is None:
            raise ValueError("not a valid host name (IP addresses go in 'ips')")
        return h


class AssetPatch(AssetIn):
    # Explicit clears: a null in a PATCH means "unchanged", these set the field to empty.
    clear: list[
        Literal["criticality", "environment", "owner", "business_unit", "location", "notes", "os"]
    ] = Field(default_factory=list)


def _apply(a: Asset, body: AssetIn) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    for k, v in body.model_dump(exclude_none=True, exclude={"hostname", "clear"}).items():
        if k == "tags":
            v = service.clean_tags(v)
        if getattr(a, k) != v:
            changes[k] = {"from": getattr(a, k), "to": v}
            setattr(a, k, v)
    for k in getattr(body, "clear", []) or []:
        if getattr(a, k) is not None:
            changes[k] = {"from": getattr(a, k), "to": None}
            setattr(a, k, None)
    return changes


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(body: AssetCreate, db: DB, auth: AuthContext = Depends(MANAGE)) -> AssetOut:
    if await db.scalar(select(Asset.id).where(Asset.hostname == body.hostname)):
        raise Conflict(f"An asset named '{body.hostname}' already exists.")
    now = utcnow()
    a = Asset(
        hostname=body.hostname,
        short_name=service.short(body.hostname),
        ips=[],
        tags=[],
        sources={"manual": now.isoformat()},
        updated_by_id=auth.user.id,
    )
    _apply(a, body)
    db.add(a)
    await db.flush()
    audit.record(
        db,
        actor=auth.actor,
        category="assets",
        action="asset.create",
        outcome="success",
        resource_type="asset",
        resource_id=a.id,
        details={"hostname": a.hostname, "criticality": a.criticality},
    )
    await db.commit()
    await db.refresh(a)
    return _out(a)


async def _get(db: AsyncSession, aid: uuid.UUID) -> Asset:
    a = await db.get(Asset, aid)
    if a is None:
        raise NotFound("Asset not found.")
    return a


@router.patch("/{aid}", response_model=AssetOut)
async def update_asset(
    aid: uuid.UUID, body: AssetPatch, db: DB, auth: AuthContext = Depends(MANAGE)
) -> AssetOut:
    a = await _get(db, aid)
    changes = _apply(a, body)
    if changes:
        a.updated_by_id = auth.user.id
        a.updated_at = utcnow()
        audit.record(
            db,
            actor=auth.actor,
            category="assets",
            action="asset.update",
            outcome="success",
            resource_type="asset",
            resource_id=a.id,
            details={"hostname": a.hostname, "changes": changes},
        )
        await db.commit()
        await db.refresh(a)
    return _out(a)


@router.delete("/{aid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(aid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> None:
    a = await _get(db, aid)
    audit.record(
        db,
        actor=auth.actor,
        category="assets",
        action="asset.delete",
        outcome="success",
        resource_type="asset",
        resource_id=a.id,
        details={"hostname": a.hostname},
    )
    await db.delete(a)
    await db.commit()


@router.post("/import")
async def import_assets(
    db: DB,
    auth: AuthContext = Depends(MANAGE),
    file: UploadFile = File(...),
    dry_run: bool = False,
) -> dict[str, Any]:
    data = await file.read(MAX_IMPORT_BYTES + 1)
    if len(data) > MAX_IMPORT_BYTES:
        raise ValidationFailed("The file is larger than 2 MB.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationFailed("The file must be UTF-8 CSV.") from exc
    rows, errors = service.parse_csv(text)
    if dry_run or not rows:
        return {"valid": len(rows), "errors": errors[:100], "created": 0, "updated": 0}
    result = await service.apply_import(db, rows, auth.user.id)
    audit.record(
        db,
        actor=auth.actor,
        category="assets",
        action="asset.import",
        outcome="success",
        details={**result, "rejected_lines": len([e for e in errors if e.startswith("line")])},
    )
    await db.commit()
    return {"valid": len(rows), "errors": errors[:100], **result}


@router.get("/import/template")
async def import_template(_: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    return {
        "columns": list(service.CSV_FIELDS),
        "example": ",".join(service.CSV_FIELDS) + "\n"
        "dc01.corp.local,10.0.0.10,Windows Server 2022,critical,production,IT Ops,"
        "Infrastructure,HQ,domain-controller;tier0,Primary domain controller\n",
    }


@router.post("/discover")
async def discover(db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Run discovery now (alerts since the last pass, and Velociraptor clients)."""
    from vexora.core.settings.models import SystemSetting

    row = await db.get(SystemSetting, "assets.discovery")
    if row is not None:  # force the Velociraptor pass too
        row.value = {**row.value, "velociraptor_at": None}
        await db.flush()
    result = await service.run_discovery(db)
    audit.record(
        db,
        actor=auth.actor,
        category="assets",
        action="asset.discover",
        outcome="success",
        details=result,
    )
    await db.commit()
    return result


@router.get("/{aid}")
async def get_asset(aid: uuid.UUID, db: DB, auth: AuthContext = Depends(READ)) -> dict[str, Any]:
    from vexora.automation.response.models import ResponseAction
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.incidents.models import Incident, IncidentLink
    from vexora.soc_operations.incidents.service import ref as inc_ref
    from vexora.soc_operations.investigations.models import Investigation, InvestigationAlert
    from vexora.soc_operations.investigations.service import ref as inv_ref

    a = await _get(db, aid)
    match = _alert_match(a)
    counts = await _alert_counts(db, [a])
    perms = auth.permissions
    # Alert titles and severities need alerts.read, like cases/incidents/responses below
    # need their own permission; assets.read alone shows only the 30-day count.
    alerts: list[Alert] = []
    by_sev: dict[str, int] = {}
    if "alerts.read" in perms:
        alerts = list(
            (
                await db.scalars(
                    select(Alert).where(match).order_by(Alert.event_time.desc()).limit(25)
                )
            ).all()
        )
        by_sev = dict(
            (
                await db.execute(
                    select(Alert.severity, func.count())
                    .where(match, Alert.event_time >= utcnow() - timedelta(days=30))
                    .group_by(Alert.severity)
                )
            ).all()
        )
    alert_ids = select(Alert.id).where(match)
    cases: list[dict[str, Any]] = []
    if "investigation.read" in perms:
        cases = [
            {
                "id": i.id,
                "ref": inv_ref(i),
                "title": i.title,
                "status": i.status,
                "severity": i.severity,
                "verdict": i.verdict,
                "created_at": i.created_at,
            }
            for i in (
                await db.scalars(
                    select(Investigation)
                    .where(
                        Investigation.id.in_(
                            select(InvestigationAlert.investigation_id).where(
                                InvestigationAlert.alert_id.in_(alert_ids)
                            )
                        )
                    )
                    .order_by(Investigation.created_at.desc())
                    .limit(15)
                )
            ).all()
        ]
    incidents: list[dict[str, Any]] = []
    if "incidents.read" in perms:
        incidents = [
            {
                "id": i.id,
                "ref": inc_ref(i),
                "title": i.title,
                "status": i.status,
                "priority": i.priority,
                "created_at": i.created_at,
            }
            for i in (
                await db.scalars(
                    select(Incident)
                    .where(
                        Incident.id.in_(
                            select(IncidentLink.incident_id).where(
                                IncidentLink.kind == "alert", IncidentLink.ref_id.in_(alert_ids)
                            )
                        )
                    )
                    .order_by(Incident.created_at.desc())
                    .limit(15)
                )
            ).all()
        ]
    responses: list[dict[str, Any]] = []
    if perms & {"response.request", "response.approve", "response.execute"}:
        targets = {a.hostname, a.short_name, *(a.ips or [])}
        responses = [
            {
                "id": r.id,
                "capability": r.capability,
                "target": r.target,
                "status": r.status,
                "created_at": r.created_at,
            }
            for r in (
                await db.scalars(
                    select(ResponseAction)
                    .where(func.lower(ResponseAction.target).in_(targets))
                    .order_by(ResponseAction.created_at.desc())
                    .limit(15)
                )
            ).all()
        ]
    return {
        **_out(a, counts.get(a.id, 0)).model_dump(),
        "alerts_by_severity_30d": {k: int(v) for k, v in by_sev.items()},
        "recent_alerts": [
            {
                "id": x.id,
                "title": x.title,
                "severity": x.severity,
                "status": x.status,
                "event_time": x.event_time,
                "asset": x.asset,
            }
            for x in alerts
        ],
        "cases": cases,
        "incidents": incidents,
        "responses": responses,
        "criticality_points": service.CRITICALITY_POINTS.get(a.criticality or "", 0),
    }


@router.get("/lookup/by-name")
async def lookup(
    db: DB,
    _: AuthContext = Depends(READ),
    name: Annotated[list[str], Query(max_length=50)] = [],  # noqa: B006
) -> dict[str, Any]:
    """Inventory context for asset names or IPs (used on alert and case pages)."""
    found = await service.match(db, [n[:253] for n in name][:50])
    return {
        k: {
            "id": a.id,
            "hostname": a.hostname,
            "criticality": a.criticality,
            "environment": a.environment,
            "owner": a.owner,
            "business_unit": a.business_unit,
        }
        for k, a in found.items()
    }
