from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, RateLimited, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import tls
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.hunting import service
from vexora.threat_intelligence.hunting.models import HuntRun, SavedHunt

router = APIRouter(prefix="/hunting", tags=["hunting"])
DB = Annotated[AsyncSession, Depends(get_db)]
PERM = "threat_hunting.execute"


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connector_id: uuid.UUID
    query: str = Field(min_length=1, max_length=5000)
    hours: int = Field(default=24, ge=1, le=24 * 30)
    limit: int = Field(default=100, ge=1, le=service.MAX_ROWS)
    index: str | None = Field(default=None, max_length=200)
    saved_hunt_id: uuid.UUID | None = None


class SavedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    connector_id: uuid.UUID
    query: str = Field(min_length=1, max_length=5000)
    index: str | None = Field(default=None, max_length=200)
    hours: int = Field(default=24, ge=1, le=24 * 30)


def _run_out(r: HuntRun, with_rows: bool = False) -> dict[str, Any]:
    out = {
        "id": r.id,
        "connector_id": r.connector_id,
        "connector_name": r.connector_name,
        "saved_hunt_id": r.saved_hunt_id,
        "language": r.language,
        "query": r.query,
        "index": r.index,
        "window_start": r.window_start,
        "window_end": r.window_end,
        "status": r.status,
        "result_count": r.result_count,
        "truncated": r.truncated,
        "duration_ms": r.duration_ms,
        "error": r.error,
        "created_at": r.created_at,
        "run_by_id": r.run_by_id,
    }
    if with_rows:
        out["rows"] = r.rows
    return out


@router.get("/connectors")
async def huntable(
    db: DB, _: AuthContext = Depends(require_permission(PERM))
) -> list[dict[str, Any]]:
    rows = (
        await db.scalars(select(Connector).where(Connector.kind == "siem").order_by(Connector.name))
    ).all()
    out = []
    for c in rows:
        lang = service.language_of(c)
        out.append(
            {
                "id": c.id,
                "name": c.name,
                "vendor": c.vendor,
                "product": c.product,
                "language": lang,
                "hint": service.HINT.get(lang or ""),
                "supported": lang is not None,
                "validated": bool((c.last_test_result or {}).get("ok")),
                "default_index": (c.config or {}).get("index_pattern"),
            }
        )
    return out


@router.post("/run")
async def run_hunt(
    body: RunIn, request: Request, db: DB, auth: AuthContext = Depends(require_permission(PERM))
) -> dict[str, Any]:
    if not await request.app.state.rate_limiter.hit(f"hunt:{auth.user.id}", 60, 600):
        raise RateLimited("Too many hunt queries. Try again in a few minutes.")
    c = await db.get(Connector, body.connector_id)
    if c is None or c.kind != "siem":
        raise NotFound("Connector not found.")
    if body.saved_hunt_id is not None:
        saved = await db.get(SavedHunt, body.saved_hunt_id)
        if saved is None:
            raise NotFound("Saved hunt not found.")
        if saved.connector_id is not None and saved.connector_id != c.id:
            raise ValidationFailed(
                "The saved hunt belongs to another connector.", code="saved_hunt_connector"
            )
    lang = service.language_of(c)
    if lang is None:
        raise ValidationFailed(
            "Hunting is not supported for this connector type yet.", code="hunt_unsupported"
        )
    if not (c.last_test_result or {}).get("ok"):
        raise ValidationFailed(
            "Run a successful connection test on this connector first.", code="connector_untested"
        )
    end = utcnow()
    start = end - timedelta(hours=body.hours)
    cfg = integrations.spec_of(c).config_model.model_validate(c.config)
    rows: list[dict[str, Any]] = []
    truncated, duration, error = False, None, None
    adapter = integrations.build_adapter(c)
    try:
        rows, truncated, duration = await service.run(
            adapter,
            c,
            cfg,
            query=body.query,
            start=start,
            end=end,
            limit=body.limit,
            index=body.index,
        )
    except (ConnectorError, tls.TLSPinMismatch) as exc:
        error = str(exc)[:1000]
    finally:
        await adapter.aclose()
    run = HuntRun(
        id=uuid.uuid4(),
        connector_id=c.id,
        connector_name=c.name,
        saved_hunt_id=body.saved_hunt_id,
        language=lang,
        query=body.query,
        index=body.index,
        window_start=start,
        window_end=end,
        status="failed" if error else "succeeded",
        result_count=len(rows),
        truncated=truncated,
        duration_ms=duration,
        error=error,
        rows=service.stored(rows),
        run_by_id=auth.user.id,
    )
    db.add(run)
    audit.record(
        db,
        category="hunting",
        action="hunt.run",
        actor=auth.actor,
        outcome="failure" if error else "success",
        resource_type="hunt_run",
        resource_id=run.id,
        details={
            "connector": c.name,
            "language": lang,
            "query": body.query[:2000],
            "hours": body.hours,
            "results": len(rows),
            "error": error,
        },
    )
    await db.commit()
    return {**_run_out(run), "rows": rows}


@router.get("/runs", response_model=Page[dict[str, Any]])
async def list_runs(
    db: DB,
    _: AuthContext = Depends(require_permission(PERM)),
    pg: PageParams = Depends(page_params),
) -> Page[dict[str, Any]]:
    stmt = select(HuntRun)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(HuntRun.created_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[_run_out(r) for r in rows], total=total, page=pg.page, page_size=pg.page_size
    )


@router.get("/runs/{rid}")
async def get_run(
    rid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission(PERM))
) -> dict[str, Any]:
    r = await db.get(HuntRun, rid)
    if r is None:
        raise NotFound("Hunt run not found.")
    return _run_out(r, with_rows=True)


@router.get("/saved")
async def list_saved(
    db: DB, _: AuthContext = Depends(require_permission(PERM))
) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(SavedHunt).order_by(SavedHunt.name))).all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "connector_id": s.connector_id,
            "query": s.query,
            "index": s.index,
            "hours": s.hours,
            "created_at": s.created_at,
        }
        for s in rows
    ]


@router.post("/saved", status_code=status.HTTP_201_CREATED)
async def save_hunt(
    body: SavedIn, db: DB, auth: AuthContext = Depends(require_permission(PERM))
) -> dict[str, Any]:
    c = await db.get(Connector, body.connector_id)
    if c is None or c.kind != "siem":
        raise NotFound("Connector not found.")
    if service.language_of(c) is None:
        raise ValidationFailed(
            "Hunting is not supported for this connector type yet.", code="hunt_unsupported"
        )
    s = SavedHunt(id=uuid.uuid4(), created_by_id=auth.user.id, **body.model_dump())
    db.add(s)
    audit.record(
        db,
        category="hunting",
        action="hunt.save",
        actor=auth.actor,
        resource_type="saved_hunt",
        resource_id=s.id,
        details={"name": s.name, "query": s.query[:2000]},
    )
    await db.commit()
    return {"id": s.id}


@router.delete("/saved/{sid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_saved(
    sid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission(PERM))
) -> None:
    s = await db.get(SavedHunt, sid)
    if s is None:
        raise NotFound("Saved hunt not found.")
    audit.record(
        db,
        category="hunting",
        action="hunt.delete",
        actor=auth.actor,
        resource_type="saved_hunt",
        resource_id=s.id,
        details={"name": s.name},
    )
    await db.delete(s)
    await db.commit()
