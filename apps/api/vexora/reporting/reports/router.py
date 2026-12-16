from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import undefer

from vexora.api.errors import NotFound, RateLimited
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.session import get_db
from vexora.reporting.reports import service, soc_sections
from vexora.reporting.reports.definitions import AUDIT_CATEGORIES, REPORT_TYPES
from vexora.reporting.reports.models import Report

router = APIRouter(prefix="/reports", tags=["reports"])
DB = Annotated[AsyncSession, Depends(get_db)]


class ReportTypeOut(BaseModel):
    key: str
    label: str
    description: str
    contents: list[str]
    allowed: bool
    missing_permissions: list[str]
    sections: list[dict[str, str]] | None = None


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_type: str = Field(max_length=32)
    start_date: date
    end_date: date
    timezone: str = Field(default="UTC", max_length=64)
    title: str | None = Field(default=None, min_length=3, max_length=200)
    categories: list[str] | None = Field(default=None, max_length=len(AUDIT_CATEGORIES))


class ReportOut(BaseModel):
    id: uuid.UUID
    report_type: str
    type_label: str
    title: str
    period_start: datetime
    period_end: datetime
    timezone: str
    parameters: dict[str, object]
    file_size: int
    page_count: int
    sha256: str
    generation_ms: int
    generated_by_label: str
    created_at: datetime


def report_out(r: Report) -> ReportOut:
    return ReportOut(
        id=r.id,
        report_type=r.report_type,
        type_label=REPORT_TYPES[r.report_type].label
        if r.report_type in REPORT_TYPES
        else r.report_type,
        title=r.title,
        period_start=r.period_start,
        period_end=r.period_end,
        timezone=r.timezone,
        parameters=r.parameters,
        file_size=r.file_size,
        page_count=r.page_count,
        sha256=r.sha256,
        generation_ms=r.generation_ms,
        generated_by_label=r.generated_by_label,
        created_at=r.created_at,
    )


def _allowed_types(perms: frozenset[str]) -> list[str]:
    return [k for k, t in REPORT_TYPES.items() if t.requires <= perms]


def _may_read(report_type: str, parameters: dict[str, object], perms: frozenset[str]) -> bool:
    """Type-level gate plus, for SOC reports, every section that went into the PDF."""
    if report_type not in _allowed_types(perms):
        return False
    if report_type == "soc_operations":
        return soc_sections.reader_may_read(parameters, perms)
    return True


@router.get("/types", response_model=list[ReportTypeOut])
async def report_types(
    db: DB, auth: AuthContext = Depends(require_permission("reports.read"))
) -> list[ReportTypeOut]:
    sources = await soc_sections.configured_sources(db)
    return [
        ReportTypeOut(
            key=t.key,
            label=t.label,
            description=t.description,
            contents=list(t.contents),
            allowed=t.requires <= auth.permissions,
            missing_permissions=sorted(t.requires - auth.permissions),
            sections=(
                soc_sections.section_status(auth.permissions, sources)
                if t.key == "soc_operations"
                else None
            ),
        )
        for t in REPORT_TYPES.values()
    ]


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
async def generate_report(
    body: ReportIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("reports.generate")),
) -> ReportOut:
    limiter = request.app.state.rate_limiter
    if not await limiter.hit(f"reports:{auth.user.id}", 20, 600):
        raise RateLimited("Report generation limit reached. Try again in a few minutes.")
    r = await service.generate(
        db,
        auth.actor,
        report_type=body.report_type,
        start=body.start_date,
        end=body.end_date,
        tz_name=body.timezone,
        title=body.title,
        categories=body.categories,
    )
    return report_out(r)


@router.get("", response_model=Page[ReportOut])
async def list_reports(
    db: DB,
    auth: AuthContext = Depends(require_permission("reports.read")),
    pg: PageParams = Depends(page_params),
) -> Page[ReportOut]:
    # Section permissions live in the JSON parameters, so visibility is decided here
    # rather than in SQL; only ids are paged before loading the rows.
    candidates = (
        await db.execute(
            select(Report.id, Report.report_type, Report.parameters)
            .where(Report.report_type.in_(_allowed_types(auth.permissions)))
            .order_by(Report.created_at.desc(), Report.id)
        )
    ).all()
    visible = [rid for rid, rt, params in candidates if _may_read(rt, params, auth.permissions)]
    page_ids = visible[pg.offset : pg.offset + pg.page_size]
    by_id = (
        {r.id: r for r in (await db.scalars(select(Report).where(Report.id.in_(page_ids)))).all()}
        if page_ids
        else {}
    )
    return Page(
        items=[report_out(by_id[i]) for i in page_ids if i in by_id],
        total=len(visible),
        page=pg.page,
        page_size=pg.page_size,
    )


async def _load(
    db: AsyncSession, report_id: uuid.UUID, auth: AuthContext, *, content: bool
) -> Report:
    stmt = select(Report).where(Report.id == report_id)
    if content:
        stmt = stmt.options(undefer(Report.content))
    r = await db.scalar(stmt)
    # Reports the caller may not read (type or included SOC sections) are
    # indistinguishable from missing ones.
    if r is None or not _may_read(r.report_type, r.parameters, auth.permissions):
        raise NotFound("Report not found.")
    return r


@router.get("/{report_id}", response_model=ReportOut)
async def get_report(
    report_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("reports.read"))
) -> ReportOut:
    return report_out(await _load(db, report_id, auth, content=False))


@router.get("/{report_id}/download")
async def download_report(
    report_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("reports.read"))
) -> Response:
    r = await _load(db, report_id, auth, content=True)
    content = r.content
    if r.object_id is not None:
        from vexora.integrations.storage import service as storage

        _, content = await storage.get(db, r.object_id)
    audit.record(
        db,
        category="reporting",
        action="report.download",
        actor=auth.actor,
        resource_type="report",
        resource_id=r.id,
        details={"sha256": r.sha256},
    )
    await db.commit()
    start = r.parameters.get("start", "")
    end = r.parameters.get("end", "")
    filename = f"vexora-{r.report_type.replace('_', '-')}-{start}-{end}.pdf".replace(":", "")
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-SHA256": r.sha256,
            "Cache-Control": "no-store",
        },
    )
