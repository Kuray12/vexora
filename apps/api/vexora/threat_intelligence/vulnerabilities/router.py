from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.threat_intel.models import CveIntel
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding as F

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])
DB = Annotated[AsyncSession, Depends(get_db)]
SEV_RANK = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=F.severity, else_=0)
SEV_NAME = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "informational"}


def _priority(kev: Any, epss: Any, cvss: Any) -> Any:
    """SQL form of vulnerabilities.service.priority (keep both in sync)."""
    return case(
        (kev.is_(True), "urgent"),
        (or_(func.coalesce(epss, 0) >= 0.10, func.coalesce(cvss, 0) >= 9.0), "high"),
        (or_(func.coalesce(epss, 0) >= 0.01, func.coalesce(cvss, 0) >= 7.0), "medium"),
        else_="low",
    )


@router.get("/stats")
async def stats(
    db: DB, _: AuthContext = Depends(require_permission("vulnerabilities.read"))
) -> dict[str, Any]:
    active = F.status == "active"
    by_sev = dict(
        (
            await db.execute(select(F.severity, func.count()).where(active).group_by(F.severity))
        ).all()
    )
    assets = await db.scalar(select(func.count(func.distinct(F.asset))).where(active))
    cves = await db.scalar(select(func.count(func.distinct(F.cve))).where(active))
    kev = await db.scalar(
        select(func.count(func.distinct(F.cve)))
        .join(CveIntel, CveIntel.cve == F.cve)
        .where(active, CveIntel.kev.is_(True))
    )
    per_cve = (
        select(F.cve, func.max(F.cvss_score).label("cvss")).where(active).group_by(F.cve).subquery()
    )
    prio = dict(
        (
            await db.execute(
                select(
                    _priority(CveIntel.kev, CveIntel.epss, per_cve.c.cvss).label("p"), func.count()
                )
                .select_from(per_cve)
                .outerjoin(CveIntel, CveIntel.cve == per_cve.c.cve)
                .group_by("p")
            )
        ).all()
    )
    sources = (
        await db.execute(
            select(Connector.id, Connector.name, Connector.cursor).where(
                Connector.kind == "siem", Connector.vendor == "wazuh"
            )
        )
    ).all()
    intel = dict(
        (
            await db.execute(
                select(Connector.product, Connector.last_success_at).where(
                    Connector.kind == "threat_intel",
                    Connector.product.in_(["kev", "epss", "nvd"]),
                    Connector.enabled.is_(True),
                )
            )
        ).all()
    )
    return {
        "active_findings": int(sum(by_sev.values())),
        "by_severity": {
            s: int(by_sev.get(s, 0)) for s in ("critical", "high", "medium", "low", "informational")
        },
        "assets": int(assets or 0),
        "cves": int(cves or 0),
        "kev_cves": int(kev or 0),
        "by_priority": {p: int(prio.get(p, 0)) for p in ("urgent", "high", "medium", "low")},
        "sources": [
            {
                "id": i,
                "name": n,
                "last_snapshot_at": (cur or {}).get("vuln_snapshot_at"),
                "last": (cur or {}).get("vuln_last"),
                "error": (cur or {}).get("vuln_error"),
            }
            for i, n, cur in sources
        ],
        "enrichment": {
            "kev": intel.get("kev"),
            "epss": intel.get("epss"),
            "kev_enabled": "kev" in intel,
            "epss_enabled": "epss" in intel,
            "nvd": intel.get("nvd"),
            "nvd_enabled": "nvd" in intel,
        },
    }


@router.get("/cves", response_model=Page[dict[str, Any]])
async def list_cves(
    db: DB,
    _: AuthContext = Depends(require_permission("vulnerabilities.read")),
    pg: PageParams = Depends(page_params),
    status: Literal["active", "resolved", "all"] = "active",
    q: Annotated[str | None, Query(max_length=100)] = None,
    priority: Annotated[list[str] | None, Query()] = None,
    kev_only: bool = False,
    asset: Annotated[str | None, Query(max_length=255)] = None,
) -> Page[dict[str, Any]]:
    w = [] if status == "all" else [F.status == status]
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        w.append(or_(F.cve.ilike(like), F.package_name.ilike(like), F.asset.ilike(like)))
    if asset:
        w.append(F.asset == asset)
    g = (
        select(
            F.cve,
            func.max(SEV_RANK).label("sev"),
            func.max(F.cvss_score).label("cvss"),
            func.count(func.distinct(F.asset)).label("assets"),
            func.count().label("findings"),
            func.array_agg(func.distinct(F.package_name)).label("packages"),
            func.min(F.first_seen).label("first_seen"),
            func.max(F.description).label("description"),
            func.max(F.published_at).label("published_at"),
        )
        .where(*w)
        .group_by(F.cve)
        .subquery()
    )
    prio = _priority(CveIntel.kev, CveIntel.epss, g.c.cvss).label("priority")
    stmt = select(g, CveIntel, prio).outerjoin(CveIntel, CveIntel.cve == g.c.cve)
    if kev_only:
        stmt = stmt.where(CveIntel.kev.is_(True))
    if priority:
        stmt = stmt.where(prio.in_(priority))
    total = await audit.count(db, stmt)
    order = case({"urgent": 0, "high": 1, "medium": 2, "low": 3}, value=prio)
    rows = (
        await db.execute(
            stmt.order_by(order, g.c.cvss.desc().nulls_last(), g.c.assets.desc(), g.c.cve)
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    items = []
    for r in rows:
        ci: CveIntel | None = r.CveIntel
        items.append(
            {
                "cve": r.cve,
                "severity": SEV_NAME[int(r.sev or 0)],
                "cvss": r.cvss if r.cvss is not None else (ci.nvd_cvss_score if ci else None),
                "assets": int(r.assets),
                "findings": int(r.findings),
                "packages": sorted(p for p in (r.packages or []) if p)[:10],
                "first_seen": r.first_seen,
                "published_at": r.published_at,
                "description": (r.description or (ci.nvd_description if ci else None) or "")[:500]
                or None,
                "priority": r.priority,
                "kev": bool(ci and ci.kev),
                "kev_date_added": ci.kev_date_added if ci else None,
                "kev_due_date": ci.kev_due_date if ci else None,
                "kev_ransomware": ci.kev_ransomware if ci else None,
                "kev_required_action": ci.kev_required_action if ci else None,
                "epss": ci.epss if ci else None,
                "epss_percentile": ci.epss_percentile if ci else None,
                "nvd": None
                if not ci or ci.nvd_fetched_at is None
                else {
                    "found": ci.nvd_status != "not_found",
                    "cvss_score": ci.nvd_cvss_score,
                    "cvss_version": ci.nvd_cvss_version,
                    "cvss_vector": ci.nvd_cvss_vector,
                    "severity": ci.nvd_severity,
                    "cwe": ci.nvd_cwe,
                    "status": ci.nvd_status,
                    "published": ci.nvd_published,
                    "last_modified": ci.nvd_last_modified,
                    "references": ci.nvd_references[:8],
                    "fetched_at": ci.nvd_fetched_at,
                },
            }
        )
    return Page(items=items, total=total, page=pg.page, page_size=pg.page_size)


@router.get("/findings", response_model=Page[dict[str, Any]])
async def list_findings(
    db: DB,
    _: AuthContext = Depends(require_permission("vulnerabilities.read")),
    pg: PageParams = Depends(page_params),
    cve: Annotated[str | None, Query(max_length=32)] = None,
    asset: Annotated[str | None, Query(max_length=255)] = None,
    status: Literal["active", "resolved", "all"] = "active",
) -> Page[dict[str, Any]]:
    stmt = select(F)
    if status != "all":
        stmt = stmt.where(F.status == status)
    if cve:
        stmt = stmt.where(F.cve == cve.upper())
    if asset:
        stmt = stmt.where(F.asset == asset)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(SEV_RANK.desc(), F.asset, F.cve).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            {
                "id": f.id,
                "asset": f.asset,
                "agent_id": f.agent_id,
                "os": f.os,
                "cve": f.cve,
                "package_name": f.package_name,
                "package_version": f.package_version,
                "package_type": f.package_type,
                "severity": f.severity,
                "source_severity": f.source_severity,
                "cvss_score": f.cvss_score,
                "cvss_version": f.cvss_version,
                "detected_at": f.detected_at,
                "first_seen": f.first_seen,
                "last_seen": f.last_seen,
                "status": f.status,
                "resolved_at": f.resolved_at,
                "reference": f.reference,
                "source_ref": f.source_ref,
            }
            for f in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/assets", response_model=Page[dict[str, Any]])
async def list_assets(
    db: DB,
    _: AuthContext = Depends(require_permission("vulnerabilities.read")),
    pg: PageParams = Depends(page_params),
) -> Page[dict[str, Any]]:
    kev = func.count(func.distinct(case((CveIntel.kev.is_(True), F.cve))))
    stmt = (
        select(
            F.asset,
            func.max(F.os).label("os"),
            func.count().label("findings"),
            func.count(func.distinct(F.cve)).label("cves"),
            func.sum(case((F.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((F.severity == "high", 1), else_=0)).label("high"),
            kev.label("kev"),
        )
        .outerjoin(CveIntel, CveIntel.cve == F.cve)
        .where(F.status == "active")
        .group_by(F.asset)
    )
    total = await audit.count(db, stmt)
    rows = (
        await db.execute(
            stmt.order_by(
                kev.desc(), func.sum(case((F.severity == "critical", 1), else_=0)).desc(), F.asset
            )
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            {
                "asset": r.asset,
                "os": r.os,
                "findings": int(r.findings),
                "cves": int(r.cves),
                "critical": int(r.critical or 0),
                "high": int(r.high or 0),
                "kev": int(r.kev or 0),
            }
            for r in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )
