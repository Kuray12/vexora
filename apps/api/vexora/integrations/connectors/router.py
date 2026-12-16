from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound, RateLimited, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors import service, tls, vendors
from vexora.integrations.connectors.models import Connector, ConnectorSyncJob
from vexora.soc_operations.alerts.models import Alert

router = APIRouter(prefix="/integrations", tags=["integrations"])
DB = Annotated[AsyncSession, Depends(get_db)]


class ConnectorIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    vendor: str = Field(default="wazuh", max_length=32)
    product: str | None = Field(default=None, max_length=64)
    config: dict[str, Any]
    credentials: dict[str, Any]
    sync_interval_seconds: int = Field(default=60, ge=30, le=86400)


class ConnectorPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=3, max_length=120)
    config: dict[str, Any] | None = None
    credentials: dict[str, Any] | None = None
    enabled: bool | None = None
    sync_interval_seconds: int | None = Field(default=None, ge=30, le=86400)
    # Editing name, configuration or credentials is a deliberate act: the caller retypes the
    # connector's current name (the UI's "unlock to edit" step). Enabling/disabling is not.
    confirm_name: str | None = Field(default=None, max_length=120)


class ConnectorOut(BaseModel):
    id: uuid.UUID
    name: str
    kind: str
    vendor: str
    product: str
    enabled: bool
    config: dict[str, Any]
    credentials_configured: bool
    credentials_updated_at: datetime | None
    sync_interval_seconds: int
    health: str
    consecutive_failures: int
    last_test_at: datetime | None
    last_test_result: dict[str, Any] | None
    last_sync_at: datetime | None
    last_success_at: datetime | None
    next_sync_at: datetime | None
    last_error: str | None
    detected_version: str | None
    cursor: dict[str, Any]
    alerts_total: int
    indicators_total: int = 0  # threat intel sources
    validated: bool  # a real connection test succeeded against this source
    created_at: datetime


class JobOut(BaseModel):
    id: uuid.UUID
    started_at: datetime
    finished_at: datetime | None
    status: str
    trigger: str
    fetched: int
    inserted: int
    duplicates: int
    runs_created: int
    pages: int
    error: str | None


class ProbeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=8, max_length=300)


async def connector_out(db: AsyncSession, c: Connector) -> ConnectorOut:
    total = await db.scalar(
        select(func.count()).select_from(Alert).where(Alert.connector_id == c.id)
    )
    return ConnectorOut(
        id=c.id,
        name=c.name,
        kind=c.kind,
        vendor=c.vendor,
        product=c.product,
        enabled=c.enabled,
        config=service.public_config(c),
        credentials_configured=bool(c.credentials_encrypted),
        credentials_updated_at=c.credentials_updated_at,
        sync_interval_seconds=c.sync_interval_seconds,
        health=c.health,
        consecutive_failures=c.consecutive_failures,
        last_test_at=c.last_test_at,
        last_test_result=c.last_test_result,
        last_sync_at=c.last_sync_at,
        last_success_at=c.last_success_at,
        next_sync_at=c.next_sync_at,
        last_error=c.last_error,
        detected_version=c.detected_version,
        cursor=c.cursor,
        alerts_total=int(total or 0),
        indicators_total=await _indicators(db, c),
        validated=bool((c.last_test_result or {}).get("ok")),
        created_at=c.created_at,
    )


async def _indicators(db: AsyncSession, c: Connector) -> int:
    if c.kind != "threat_intel":
        return 0
    from vexora.threat_intelligence.threat_intel.models import CveIntel, Indicator

    if c.vendor in ("cisa", "first"):
        col = CveIntel.kev_date_added if c.vendor == "cisa" else CveIntel.epss
        return int(
            await db.scalar(select(func.count()).select_from(CveIntel).where(col.is_not(None))) or 0
        )
    return int(
        await db.scalar(
            select(func.count()).select_from(Indicator).where(Indicator.connector_id == c.id)
        )
        or 0
    )


async def _get(db: AsyncSession, cid: uuid.UUID) -> Connector:
    c = await db.get(Connector, cid)
    if c is None:
        raise NotFound("Connector not found.")
    return c


async def _limit(request: Request, auth: AuthContext, key: str) -> None:
    if not await request.app.state.rate_limiter.hit(f"{key}:{auth.user.id}", 30, 600):
        raise RateLimited("Too many connection attempts. Try again in a few minutes.")


@router.get("/connectors", response_model=list[ConnectorOut])
async def list_connectors(
    db: DB,
    _: AuthContext = Depends(require_permission("integrations.read")),
    kind: str | None = None,
) -> list[ConnectorOut]:
    stmt = select(Connector).order_by(Connector.name)
    if kind:
        stmt = stmt.where(Connector.kind == kind)
    rows = (await db.scalars(stmt)).all()
    return [await connector_out(db, c) for c in rows]


@router.post("/connectors", response_model=ConnectorOut, status_code=status.HTTP_201_CREATED)
async def create_connector(
    body: ConnectorIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.create")),
) -> ConnectorOut:
    try:
        spec = vendors.get(body.vendor, body.product)
    except KeyError as exc:
        raise ValidationFailed("Unsupported SIEM vendor.", code="unsupported_vendor") from exc
    try:
        cfg = spec.config_model.model_validate(body.config)
    except ValidationError as exc:
        raise _invalid(exc, "config") from exc
    try:
        creds = spec.credentials_model.model_validate(body.credentials)
    except ValidationError as exc:
        raise _invalid(exc, "credentials") from exc
    c = await service.create(
        db,
        auth.actor,
        name=body.name,
        config=cfg,
        credentials=creds,
        sync_interval_seconds=body.sync_interval_seconds,
    )
    return await connector_out(db, c)


class DraftTestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor: str = Field(max_length=32)
    product: str | None = Field(default=None, max_length=64)
    config: dict[str, Any]
    credentials: dict[str, Any]


@router.post("/connector-tests")
async def test_unsaved_connector(
    body: DraftTestIn,
    request: Request,
    auth: AuthContext = Depends(require_permission("integrations.create")),
) -> dict[str, Any]:
    """Test a connector configuration before saving it. Nothing is stored."""
    await _limit(request, auth, "connector-test")
    try:
        spec = vendors.get(body.vendor, body.product)
    except KeyError as exc:
        raise ValidationFailed("Unsupported SIEM vendor.", code="unsupported_vendor") from exc
    try:
        cfg = spec.config_model.model_validate(body.config)
    except ValidationError as exc:
        raise _invalid(exc, "config") from exc
    try:
        creds = spec.credentials_model.model_validate(body.credentials)
    except ValidationError as exc:
        raise _invalid(exc, "credentials") from exc
    return await service.test_draft(auth.actor, spec, cfg, creds)


def _invalid(exc: ValidationError, where: str) -> ValidationFailed:
    # Never echo submitted values (they may be secrets); only location + message.
    return ValidationFailed(
        "Invalid connector configuration." if where == "config" else "Invalid credentials.",
        code="invalid_connector_config",
        details=[{"loc": [where, *e["loc"]], "message": e["msg"]} for e in exc.errors()],
    )


@router.get("/vendors")
async def list_vendors(
    _: AuthContext = Depends(require_permission("integrations.read")),
    kind: str = "siem",
) -> list[dict[str, Any]]:
    """Supported connectors of one kind and the fields their connect form needs."""
    return [v.public() for v in vendors.of_kind(kind)]


@router.get("/connectors/{cid}", response_model=ConnectorOut)
async def get_connector(
    cid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("integrations.read"))
) -> ConnectorOut:
    return await connector_out(db, await _get(db, cid))


@router.patch("/connectors/{cid}", response_model=ConnectorOut)
async def update_connector(
    cid: uuid.UUID,
    body: ConnectorPatch,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.update")),
) -> ConnectorOut:
    c = await _get(db, cid)
    sensitive = body.name is not None or body.config is not None or body.credentials is not None
    if sensitive and (body.confirm_name or "").strip() != c.name:
        raise ValidationFailed(
            "Type the connector's name exactly to confirm this change.",
            code="confirm_name_required",
        )
    try:
        await service.update(
            db,
            auth.actor,
            c,
            name=body.name,
            config=body.config,
            credentials=body.credentials,
            enabled=body.enabled,
            sync_interval_seconds=body.sync_interval_seconds,
        )
    except ValidationError as exc:
        creds_model = service.spec_of(c).credentials_model.__name__
        raise _invalid(exc, "credentials" if exc.title == creds_model else "config") from exc
    return await connector_out(db, c)


@router.delete("/connectors/{cid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_connector(
    cid: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.delete")),
    confirm_name: Annotated[str | None, Query(max_length=120)] = None,
) -> None:
    c = await _get(db, cid)
    # Deleting is deliberate, like editing: the caller retypes the connector's current name.
    if (confirm_name or "").strip() != c.name:
        raise ValidationFailed(
            "Type the connector's name exactly to confirm the deletion.",
            code="confirm_name_required",
        )
    if c.kind == "storage":
        from vexora.integrations.storage.models import StoredObject

        held = await db.scalar(
            select(func.count()).select_from(StoredObject).where(StoredObject.connector_id == c.id)
        )
        if held:
            raise Conflict(
                f"{held} stored objects (evidence, reports) live in this provider; "
                "it cannot be deleted. Disable it instead.",
                code="storage_in_use",
            )
    audit.record(
        db,
        category="integrations",
        action="connector.delete",
        actor=auth.actor,
        resource_type="connector",
        resource_id=c.id,
        details={"name": c.name},
    )
    await db.delete(c)  # alerts are kept (connector_id set NULL) as historical evidence
    await db.commit()


@router.post("/connectors/{cid}/test")
async def test_connector(
    cid: uuid.UUID,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.update")),
) -> dict[str, Any]:
    await _limit(request, auth, "connector-test")
    return await service.run_test(db, auth.actor, await _get(db, cid))


@router.post("/connectors/{cid}/retrust", response_model=ConnectorOut)
async def retrust_certificate(
    cid: uuid.UUID,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("integrations.update")),
) -> ConnectorOut:
    """Pin the certificate the server presents now (after an intentional renewal)."""
    await _limit(request, auth, "connector-test")
    c = await service.retrust(db, auth.actor, await _get(db, cid))
    return await connector_out(db, c)


@router.post("/connectors/{cid}/sync", response_model=ConnectorOut)
async def sync_now(
    cid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("integrations.update"))
) -> ConnectorOut:
    c = await _get(db, cid)
    if not c.enabled:
        raise ValidationFailed("Enable the connector before syncing.", code="connector_disabled")
    c.next_sync_at = utcnow()  # the worker picks it up on its next tick
    audit.record(
        db,
        category="integrations",
        action="connector.sync_now",
        actor=auth.actor,
        resource_type="connector",
        resource_id=c.id,
    )
    await db.commit()
    return await connector_out(db, c)


@router.get("/connectors/{cid}/jobs", response_model=Page[JobOut])
async def list_jobs(
    cid: uuid.UUID,
    db: DB,
    _: AuthContext = Depends(require_permission("integrations.read")),
    pg: PageParams = Depends(page_params),
) -> Page[JobOut]:
    await _get(db, cid)
    stmt = select(ConnectorSyncJob).where(ConnectorSyncJob.connector_id == cid)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(ConnectorSyncJob.started_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[JobOut.model_validate(j, from_attributes=True) for j in rows],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.post("/tls-probe")
async def tls_probe(
    body: ProbeIn,
    request: Request,
    auth: AuthContext = Depends(require_permission("integrations.create")),
) -> dict[str, Any]:
    """Show a server's certificate (no credentials sent) so an admin can review and pin it."""
    await _limit(request, auth, "tls-probe")
    try:
        info = await tls.probe_untrusted_certificate(body.url)
    except ValueError as exc:
        raise ValidationFailed(str(exc), code="invalid_url") from exc
    except OSError as exc:
        raise ValidationFailed(
            f"Could not retrieve the certificate: {exc}", code="probe_failed"
        ) from exc
    await audit.record_now(
        category="integrations",
        action="connector.tls_probe",
        ctx=auth.ctx,
        actor_user_id=auth.user.id,
        actor_label=auth.user.email,
        details={"url": body.url, "sha256": info.sha256},
    )
    return info.as_dict()
