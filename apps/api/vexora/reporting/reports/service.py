from __future__ import annotations

import asyncio
import hashlib
import time as _time
import uuid
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import PermissionDenied, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.settings import service as settings_service
from vexora.reporting.reports import collect, soc_sections
from vexora.reporting.reports.definitions import AUDIT_CATEGORIES, REPORT_TYPES, ReportType
from vexora.reporting.reports.document import ReportDoc
from vexora.reporting.reports.models import Report
from vexora.reporting.reports.render import render_pdf

MAX_PERIOD_DAYS = 366

COMMON_METHODOLOGY = [
    "All figures are computed by database queries over the reporting period at generation "
    "time. No value is estimated, sampled or produced by an AI model.",
    "The reporting period starts at 00:00 on the start date and ends at 24:00 on the end date "
    "in the selected timezone. Timestamps are stored in UTC and shown in that timezone.",
    "Priorities are rule-based ordinal rankings, not probabilities.",
    "The PDF is stored with its SHA-256 digest; the digest is recorded in the audit log and "
    "returned with every download, so a copy can be verified later.",
]


def check_access(rt: ReportType, permissions: frozenset[str]) -> None:
    missing = sorted(rt.requires - permissions)
    if missing:
        raise PermissionDenied(
            f"The {rt.label} requires additional permissions.", details={"missing": missing}
        )


def resolve_period(start: date, end: date, tz_name: str) -> collect.Period:
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValidationFailed(f"Unknown timezone '{tz_name}'.", code="invalid_timezone") from exc
    if end < start:
        raise ValidationFailed("The end date is before the start date.", code="invalid_period")
    today = datetime.now(tz).date()
    if start > today:
        raise ValidationFailed("The period cannot start in the future.", code="invalid_period")
    if end > today:
        raise ValidationFailed("The end date cannot be in the future.", code="invalid_period")
    if (end - start).days + 1 > MAX_PERIOD_DAYS:
        raise ValidationFailed(
            f"The period may cover at most {MAX_PERIOD_DAYS} days.", code="period_too_long"
        )
    s = datetime.combine(start, time.min, tz).astimezone(UTC)
    e = datetime.combine(end + timedelta(days=1), time.min, tz).astimezone(UTC)
    return collect.Period(s, e, tz)


async def generate(
    db: AsyncSession,
    actor: Actor,
    *,
    report_type: str,
    start: date,
    end: date,
    tz_name: str,
    title: str | None,
    categories: list[str] | None,
) -> Report:
    rt = REPORT_TYPES.get(report_type)
    if rt is None:
        raise ValidationFailed("Unknown report type.", code="unknown_report_type")
    check_access(rt, actor.permissions)
    p = resolve_period(start, end, tz_name)
    if categories:
        bad = sorted(set(categories) - set(AUDIT_CATEGORIES))
        if bad:
            raise ValidationFailed("Unknown audit categories.", details={"unknown": bad})
        if report_type != "audit_trail":
            raise ValidationFailed("Categories apply only to the Audit Trail Report.")

    t0 = _time.perf_counter()
    if report_type == "soc_operations":
        kpis, hl, cov, sections = await soc_sections.build(db, p, actor.permissions)
    elif report_type == "security_access":
        kpis, hl, cov, sections = collect.security_access_doc(
            await collect.security_access(db, p), p
        )
    else:
        kpis, hl, cov, sections = collect.audit_trail_doc(
            await collect.audit_trail(db, p, categories or None), p
        )

    org = (await settings_service.load(db)).organization.name
    report_id = uuid.uuid4()
    now = datetime.now(p.tz)
    period_label = f"{start.strftime('%d %b %Y')} – {end.strftime('%d %b %Y')}"
    doc = ReportDoc(
        type_label=rt.label,
        title=(title or rt.label).strip(),
        subtitle=rt.description,
        organization=org,
        period_label=period_label,
        timezone=p.tz.key,
        generated_at_label=f"{now.strftime('%d %b %Y, %H:%M')} {now.tzname()}",
        generated_by=actor.label,
        report_id=str(report_id),
        kpis=kpis,
        highlights=hl,
        coverage=cov,
        sections=sections,
        methodology=COMMON_METHODOLOGY,
    )
    # Rendering is CPU-bound: keep it off the event loop.
    pdf, pages = await asyncio.to_thread(render_pdf, doc)
    digest = hashlib.sha256(pdf).hexdigest()
    report = Report(
        id=report_id,
        report_type=report_type,
        title=doc.title,
        period_start=p.start,
        period_end=p.end,
        timezone=p.tz.key,
        parameters={
            "start": start.isoformat(),
            "end": end.isoformat(),
            **({"categories": categories} if categories else {}),
            **(
                {"sections_included": soc_sections.included_sections(cov)}
                if report_type == "soc_operations"
                else {}
            ),
        },
        file_size=len(pdf),
        page_count=pages,
        sha256=digest,
        content=None,
        generation_ms=int((_time.perf_counter() - t0) * 1000),
        generated_by_id=actor.user_id,
        generated_by_label=actor.label,
    )
    from vexora.integrations.storage import service as storage

    if await storage.active(db) is None:
        report.content = pdf  # no storage provider: the PDF stays with the report, as before
    else:
        obj = await storage.put(db, actor, pdf, purpose="report", content_type="application/pdf")
        report.object_id = obj.id
    db.add(report)
    audit.record(
        db,
        category="reporting",
        action="report.generate",
        actor=actor,
        resource_type="report",
        resource_id=report_id,
        details={
            "type": report_type,
            "period": period_label,
            "timezone": p.tz.key,
            "pages": pages,
            "bytes": len(pdf),
            "sha256": digest,
        },
    )
    await db.commit()
    return report
