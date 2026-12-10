"""Built-in Sigma rule libraries (SigmaHQ, agentic attacks): browse, enable/disable, clone."""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import Text, and_, cast, false, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.detection import library, runner, service
from vexora.threat_intelligence.detection.models import DetectionHit, DetectionRun, SigmaLibraryRule

router = APIRouter(prefix="/detection", tags=["detection"])
DB = Annotated[AsyncSession, Depends(get_db)]
MAX_ENABLED = 1500
L = SigmaLibraryRule


async def my_siems(db: AsyncSession) -> list[dict[str, Any]]:
    rows = (
        await db.scalars(select(Connector).where(Connector.kind == "siem").order_by(Connector.name))
    ).all()
    out = []
    for c in rows:
        vendor = runner.vendor_of(c)
        if vendor is None:
            continue
        info = (c.cursor or {}).get("detection_data") or {}
        out.append(
            {
                "id": c.id,
                "name": c.name,
                "vendor": vendor,
                "enabled": c.enabled,
                "validated": bool((c.last_test_result or {}).get("ok")),
                "index": info.get("index"),
                "archives": info.get("archives"),
                "needs": info.get("needs") or {},
                "checked_at": info.get("checked_at"),
                "window": info.get("window") or f"last {info.get('window_days', 7)} days",
                "error": info.get("error"),
            }
        )
    return out


def _need(v: str) -> Any:
    return L.support[v]["needs"].astext


def _ok(v: str) -> Any:
    return L.support[v]["ok"].as_boolean()


def _runnable_cond(siems: list[dict[str, Any]]) -> Any:
    vendors = {s["vendor"] for s in siems}
    return or_(*[_ok(v) for v in vendors]) if vendors else false()


def _data_cond(siems: list[dict[str, Any]]) -> Any:
    parts = []
    for s in siems:
        have = [n for n, cnt in (s["needs"] or {}).items() if cnt]
        if have:
            parts.append(and_(_ok(s["vendor"]), _need(s["vendor"]).in_(have)))
    return or_(*parts) if parts else false()


def _status_for(r: SigmaLibraryRule, siems: list[dict[str, Any]]) -> dict[str, Any]:
    runnable = data = False
    reason = need = None
    for s in siems:
        sup = (r.support or {}).get(s["vendor"]) or {}
        need = need or sup.get("needs")
        if sup.get("ok"):
            runnable = True
            if (s["needs"] or {}).get(sup.get("needs")):
                data = True
        else:
            reason = reason or sup.get("reason")
    if not siems:
        sup = (r.support or {}).get("wazuh") or {}
        need, reason = sup.get("needs"), "no Wazuh or Elastic connector configured"
    return {
        "runnable": runnable,
        "data_available": data,
        "need": need,
        "reason": None if runnable else reason,
    }


class Filters(BaseModel):
    q: str | None = Field(default=None, max_length=100)
    level: list[str] | None = None
    upstream_status: list[str] | None = None
    product: str | None = Field(default=None, max_length=40)
    need: str | None = Field(default=None, max_length=20)
    runnable: bool | None = None
    data: bool | None = None
    enabled: bool | None = None
    technique: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")
    source: str | None = Field(default=None, max_length=16)


def _apply(stmt: Any, f: Filters, siems: list[dict[str, Any]]) -> Any:
    stmt = stmt.where(L.removed_upstream.is_(False))
    if f.source:
        stmt = stmt.where(L.source == f.source)
    if f.q:
        like = f"%{f.q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(L.title).like(like),
                func.lower(L.description).like(like),
                L.sigma_id == f.q,
                func.lower(L.path).like(like),
            )
        )
    if f.level:
        stmt = stmt.where(L.level.in_(f.level))
    if f.upstream_status:
        stmt = stmt.where(L.upstream_status.in_(f.upstream_status))
    if f.product:
        stmt = stmt.where(L.logsource["product"].astext == f.product)
    if f.need:
        stmt = stmt.where(L.support["wazuh"]["needs"].astext == f.need)
    if f.runnable is not None:
        c = _runnable_cond(siems)
        stmt = stmt.where(c if f.runnable else ~c)
    if f.data is not None:
        c = _data_cond(siems)
        stmt = stmt.where(c if f.data else ~c)
    if f.enabled is not None:
        stmt = stmt.where(L.enabled.is_(f.enabled))
    if f.technique:
        stmt = stmt.where(cast(L.techniques, Text).like(f'%"{f.technique}%'))
    return stmt


async def _runs(
    db: AsyncSession, kind: str, ids: list[uuid.UUID]
) -> dict[uuid.UUID, dict[str, Any]]:
    if not ids:
        return {}
    rows = (
        await db.scalars(
            select(DetectionRun).where(
                DetectionRun.rule_kind == kind, DetectionRun.rule_id.in_(ids)
            )
        )
    ).all()
    out: dict[uuid.UUID, dict[str, Any]] = {}
    for s in rows:
        cur = out.setdefault(
            s.rule_id,
            {
                "hits_total": 0,
                "last_run_at": None,
                "last_status": None,
                "last_error": None,
                "last_hit_at": None,
            },
        )
        cur["hits_total"] += s.hits_total or 0
        if s.last_run_at and (cur["last_run_at"] is None or s.last_run_at > cur["last_run_at"]):
            cur.update(
                last_run_at=s.last_run_at, last_status=s.last_status, last_error=s.last_error
            )
        if s.last_hit_at and (cur["last_hit_at"] is None or s.last_hit_at > cur["last_hit_at"]):
            cur["last_hit_at"] = s.last_hit_at
    return out


def _row(
    r: SigmaLibraryRule, siems: list[dict[str, Any]], run: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "id": r.id,
        "source": r.source,
        "sigma_id": r.sigma_id,
        "title": r.title,
        "level": r.level,
        "upstream_status": r.upstream_status,
        "logsource": r.logsource,
        "techniques": r.techniques,
        "tactics": r.tactics,
        "author": r.author,
        "path": r.path,
        "enabled": r.enabled,
        "for_my_siem": _status_for(r, siems),
        "run": run,
    }


@router.get("/library/meta")
async def library_meta(
    db: DB, _: AuthContext = Depends(require_permission("detection.read"))
) -> dict[str, Any]:
    siems = await my_siems(db)
    base = select(func.count()).select_from(L).where(L.removed_upstream.is_(False))
    total = await db.scalar(base)
    enabled = await db.scalar(base.where(L.enabled.is_(True)))
    runnable = await db.scalar(base.where(_runnable_cond(siems)))
    with_data = await db.scalar(base.where(_data_cond(siems)))
    by_need = dict(
        (
            await db.execute(
                select(L.support["wazuh"]["needs"].astext, func.count())
                .where(L.removed_upstream.is_(False))
                .group_by(text("1"))
            )
        ).all()
    )
    products = (
        await db.execute(
            select(L.logsource["product"].astext, func.count())
            .where(L.removed_upstream.is_(False))
            .group_by(text("1"))
            .order_by(func.count().desc())
        )
    ).all()
    m = library.manifest()
    per_source = dict(
        (
            await db.execute(
                select(L.source, func.count())
                .where(L.removed_upstream.is_(False))
                .group_by(L.source)
            )
        ).all()
    )
    return {
        "release": m["release"],
        "source": m["source"],
        "license": m["license"],
        "sources": [
            {
                "key": s["key"],
                "name": s["name"],
                "short": s["short"],
                "release": s["release"],
                "url": s["source"],
                "license": s["license"],
                "license_url": s.get("license_url"),
                "rules": int(per_source.get(s["key"], 0)),
            }
            for s in library.sources()
        ],
        "total": int(total or 0),
        "enabled": int(enabled or 0),
        "runnable": int(runnable or 0),
        "with_data": int(with_data or 0),
        "max_enabled": MAX_ENABLED,
        "by_need": {str(k): int(v) for k, v in by_need.items()},
        "products": [{"product": p, "rules": int(n)} for p, n in products if p],
        "siems": siems,
    }


@router.get("/library", response_model=Page[dict[str, Any]])
async def list_library(
    db: DB,
    _: AuthContext = Depends(require_permission("detection.read")),
    pg: PageParams = Depends(page_params),
    q: Annotated[str | None, Query(max_length=100)] = None,
    level: Annotated[list[str] | None, Query()] = None,
    upstream_status: Annotated[list[str] | None, Query()] = None,
    product: Annotated[str | None, Query(max_length=40)] = None,
    need: Annotated[str | None, Query(max_length=20)] = None,
    runnable: bool | None = None,
    data: bool | None = None,
    enabled: bool | None = None,
    technique: Annotated[str | None, Query(pattern=r"^T\d{4}(\.\d{3})?$")] = None,
    source: Annotated[str | None, Query(max_length=16)] = None,
) -> Page[dict[str, Any]]:
    siems = await my_siems(db)
    f = Filters(
        q=q,
        level=level,
        upstream_status=upstream_status,
        product=product,
        need=need,
        runnable=runnable,
        data=data,
        enabled=enabled,
        technique=technique,
        source=source,
    )
    stmt = _apply(select(L), f, siems)
    total = await audit.count(db, stmt)
    level_rank = func.array_position(
        func.string_to_array("critical,high,medium,low,informational", ","), L.level
    )
    rows = (
        await db.scalars(
            stmt.order_by(L.enabled.desc(), level_rank, L.title)
            .offset(pg.offset)
            .limit(pg.page_size)
        )
    ).all()
    runs = await _runs(db, "library", [r.id for r in rows])
    return Page(
        items=[_row(r, siems, runs.get(r.id)) for r in rows],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/library/{rid}")
async def get_library_rule(
    rid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("detection.read"))
) -> dict[str, Any]:
    r = await db.get(L, rid)
    if r is None:
        raise NotFound("Rule not found")
    siems = await my_siems(db)
    per_conn = (
        await db.execute(
            select(DetectionRun, Connector.name)
            .join(Connector, Connector.id == DetectionRun.connector_id)
            .where(DetectionRun.rule_kind == "library", DetectionRun.rule_id == rid)
        )
    ).all()
    hits = (
        await db.scalars(
            select(DetectionHit)
            .where(DetectionHit.rule_kind == "library", DetectionHit.rule_id == rid)
            .order_by(DetectionHit.created_at.desc())
            .limit(20)
        )
    ).all()
    return {
        **_row(r, siems, (await _runs(db, "library", [rid])).get(rid)),
        "content": r.content,
        "description": r.description,
        "falsepositives": r.falsepositives,
        "references": r.references,
        "rule_date": r.rule_date,
        "rule_modified": r.rule_modified,
        "release": r.release,
        "url": library.rule_url(r.path, r.source),
        "source_name": library.manifest(r.source)["name"],
        "license": library.manifest(r.source)["license"],
        "support": r.support,
        "compiled": r.compiled,
        "enabled_at": r.enabled_at,
        "runs": [
            {
                "connector": name,
                "last_run_at": s.last_run_at,
                "last_status": s.last_status,
                "last_error": s.last_error,
                "last_hits": s.last_hits,
                "hits_total": s.hits_total,
                "last_hit_at": s.last_hit_at,
            }
            for s, name in per_conn
        ],
        "hits": [
            {
                "alert_id": h.alert_id,
                "source_ref": h.source_ref,
                "event_time": h.event_time,
                "created_alert": h.created_alert,
                "at": h.created_at,
            }
            for h in hits
        ],
    }


class EnableIn(BaseModel):
    enabled: bool


async def _enabled_count(db: AsyncSession) -> int:
    return int(await db.scalar(select(func.count()).select_from(L).where(L.enabled.is_(True))) or 0)


@router.post("/library/{rid}/enabled")
async def set_library_enabled(
    rid: uuid.UUID,
    body: EnableIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    r = await db.get(L, rid)
    if r is None or r.removed_upstream:
        raise NotFound("Rule not found")
    siems = await my_siems(db)
    st = _status_for(r, siems)
    if body.enabled and not st["runnable"]:
        raise Conflict(f"This rule cannot run on your SIEM: {st['reason']}.")
    if body.enabled and not r.enabled and await _enabled_count(db) >= MAX_ENABLED:
        raise Conflict(f"At most {MAX_ENABLED} library rules can be enabled at once.")
    if r.enabled != body.enabled:
        r.enabled = body.enabled
        r.enabled_by_id = auth.user.id if body.enabled else None
        r.enabled_at = utcnow() if body.enabled else None
        audit.record(
            db,
            category="detection",
            action="sigma_library.enable" if body.enabled else "sigma_library.disable",
            actor=auth.actor,
            resource_type="sigma_library_rule",
            resource_id=r.id,
            details={
                "title": r.title,
                "sigma_id": r.sigma_id,
                "data_available": st["data_available"],
            },
        )
        await db.commit()
    return _row(r, siems, (await _runs(db, "library", [rid])).get(rid))


class BulkIn(Filters):
    set_enabled: bool
    expected: int = Field(ge=0, le=10000)


@router.post("/library/bulk")
async def bulk_library(
    body: BulkIn, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    """Enable/disable every rule matching the filters. `expected` must equal the match count."""
    siems = await my_siems(db)
    f = Filters(**body.model_dump(exclude={"set_enabled", "expected"}))
    stmt = _apply(select(L.id), f, siems).where(L.enabled.is_(not body.set_enabled))
    if body.set_enabled:
        stmt = stmt.where(_runnable_cond(siems))
    ids = list((await db.scalars(stmt)).all())
    if len(ids) != body.expected:
        raise Conflict(
            f"The filter now matches {len(ids)} rules, not {body.expected}. Review and try again."
        )
    if body.set_enabled and await _enabled_count(db) + len(ids) > MAX_ENABLED:
        raise Conflict(f"At most {MAX_ENABLED} library rules can be enabled at once.")
    if ids:
        await db.execute(
            update(L)
            .where(L.id.in_(ids))
            .values(
                enabled=body.set_enabled,
                enabled_by_id=auth.user.id if body.set_enabled else None,
                enabled_at=utcnow() if body.set_enabled else None,
            )
        )
        audit.record(
            db,
            category="detection",
            action="sigma_library.bulk_enable"
            if body.set_enabled
            else "sigma_library.bulk_disable",
            actor=auth.actor,
            details={"rules": len(ids), "filters": f.model_dump(exclude_none=True)},
        )
        await db.commit()
    return {"changed": len(ids), "enabled_total": await _enabled_count(db)}


@router.post("/library/bulk/preview")
async def bulk_preview(
    body: BulkIn, db: DB, _: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    siems = await my_siems(db)
    f = Filters(**body.model_dump(exclude={"set_enabled", "expected"}))
    stmt = _apply(select(func.count()).select_from(L), f, siems).where(
        L.enabled.is_(not body.set_enabled)
    )
    if body.set_enabled:
        stmt = stmt.where(_runnable_cond(siems))
    return {"matches": int(await db.scalar(stmt) or 0)}


ID_LINE = re.compile(r"^id:\s*.+$", re.M)


@router.post("/library/{rid}/clone", status_code=201)
async def clone_library_rule(
    rid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    r = await db.get(L, rid)
    if r is None:
        raise NotFound("Rule not found")
    new_id = uuid.uuid4()
    content = ID_LINE.sub(f"id: {new_id}", r.content, count=1)
    if "related:" not in content:
        content = content.replace(
            f"id: {new_id}\n",
            f"id: {new_id}\nrelated:\n    - id: {r.sigma_id}\n      type: derived\n",
            1,
        )
    src = library.manifest(r.source)
    header = (
        f"# Derived from {src['short']} rule {r.sigma_id} ({library.rule_url(r.path, r.source)})\n"
        f"# Original author(s): {r.author or 'unknown'} - {src['license']}\n"
    )
    rule = await service.create(db, auth.actor, header + content, origin=r.source)
    await db.commit()
    return {"id": rule.id}


@router.post("/siems/{cid}/refresh")
async def refresh_siem_data(
    cid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    c = await db.get(Connector, cid)
    if c is None or c.kind != "siem" or runner.vendor_of(c) is None:
        raise NotFound("Connector not found")
    if not (c.last_test_result or {}).get("ok"):
        raise ValidationFailed("Run a successful connection test on this connector first.")
    info = await runner.refresh_availability(db, c)
    await audit.record_now(
        category="detection",
        action="detection.data_probe",
        actor=auth.actor,
        details={"connector": c.name},
    )
    return info


# --------------------------------------------------------------------------- VEXORA analytics


def _analytic_out(
    a: Any, siems: list[dict[str, Any]], run: dict[str, Any] | None
) -> dict[str, Any]:
    from vexora.threat_intelligence.detection import analytics

    eff = analytics.effective(a)
    noise = a.kind == "noise"
    data = noise or any((s["needs"] or {}).get(analytics.NEED) for s in siems)
    return {
        "id": a.id,
        "key": a.key,
        "title": a.title,
        "description": a.description,
        "kind": a.kind,
        "level": a.level,
        "techniques": a.techniques,
        "tactics": a.tactics,
        "events": a.definition.get("events"),
        "group_by": a.definition.get("group_by"),
        "field": a.definition.get("field"),
        "params": eff,
        "defaults": a.definition.get("defaults") or {},
        "tunable": {k: analytics.TUNABLE[k] for k in eff if k in analytics.TUNABLE},
        "exclusions": analytics.exclusions(a),
        "excludable": [f for f in a.definition.get("group_by") or [] if f in analytics.EXCLUDABLE],
        "guidance": a.guidance,
        "false_positives": a.false_positives,
        "enabled": a.enabled,
        "author": "VEXORA",
        "for_my_siem": {
            "runnable": noise or bool(siems),
            "data_available": data,
            "need": "VEXORA alerts" if noise else "authentication events",
            "reason": None if noise or siems else "no SIEM connector configured",
        },
        "mapping": {
            v: {
                "events": {e: analytics.CLASSES[v][e] for e in a.definition.get("events") or []},
                "fields": {
                    f: (analytics.FIELDS[v][f][0] if v == "qradar" else analytics.FIELDS[v][f])
                    for f in [
                        *(a.definition.get("group_by") or []),
                        *([a.definition["field"]] if a.definition.get("field") else []),
                    ]
                },
            }
            for v in analytics.CLASSES
        }
        if not noise
        else {},
        "run": run,
    }


@router.get("/analytics")
async def list_analytics(
    db: DB, _: AuthContext = Depends(require_permission("detection.read"))
) -> list[dict[str, Any]]:
    from vexora.threat_intelligence.detection.models import AnalyticRule

    siems = await my_siems(db)
    rows = (await db.scalars(select(AnalyticRule).order_by(AnalyticRule.title))).all()
    runs = await _runs(db, "analytic", [r.id for r in rows])
    return [_analytic_out(r, siems, runs.get(r.id)) for r in rows]


async def _analytic(db: AsyncSession, aid: uuid.UUID) -> Any:
    from vexora.threat_intelligence.detection.models import AnalyticRule

    a = await db.get(AnalyticRule, aid)
    if a is None:
        raise NotFound("Analytic not found")
    return a


@router.post("/analytics/{aid}/enabled")
async def set_analytic_enabled(
    aid: uuid.UUID,
    body: EnableIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    a = await _analytic(db, aid)
    siems = await my_siems(db)
    if body.enabled and not siems and a.kind != "noise":
        raise Conflict("Connect a SIEM first.")
    if a.enabled != body.enabled:
        a.enabled = body.enabled
        a.enabled_by_id = auth.user.id if body.enabled else None
        a.enabled_at = utcnow() if body.enabled else None
        audit.record(
            db,
            category="detection",
            action="analytic.enable" if body.enabled else "analytic.disable",
            actor=auth.actor,
            resource_type="analytic_rule",
            resource_id=a.id,
            details={"key": a.key, "title": a.title},
        )
        await db.commit()
    return _analytic_out(a, siems, (await _runs(db, "analytic", [a.id])).get(a.id))


class ParamsIn(BaseModel):
    threshold: int | None = None
    timespan_minutes: int | None = None
    learning_days: int | None = None
    factor: float | None = None
    min_count: int | None = None
    min_alerts: int | None = None
    window_hours: int | None = None
    min_closed: int | None = None
    days: int | None = None
    fp_ratio: float | None = None


@router.patch("/analytics/{aid}/params")
async def tune_analytic(
    aid: uuid.UUID,
    body: ParamsIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    from vexora.threat_intelligence.detection import analytics

    a = await _analytic(db, aid)
    allowed = set((a.definition.get("defaults") or {}).keys())
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        if k not in allowed:
            raise ValidationFailed(f"'{k}' does not apply to this analytic.")
        lo, hi = analytics.TUNABLE[k]
        if not lo <= v <= hi:
            raise ValidationFailed(f"'{k}' must be between {lo} and {hi}.")
    before = analytics.effective(a)
    a.params = {**(a.params or {}), **changes}
    audit.record(
        db,
        category="detection",
        action="analytic.tune",
        actor=auth.actor,
        resource_type="analytic_rule",
        resource_id=a.id,
        details={"key": a.key, "before": before, "after": analytics.effective(a)},
    )
    await db.commit()
    return _analytic_out(a, await my_siems(db), (await _runs(db, "analytic", [a.id])).get(a.id))


@router.post("/analytics/{aid}/reset")
async def reset_analytic_params(
    aid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    a = await _analytic(db, aid)
    a.params = {"exclude": a.params["exclude"]} if (a.params or {}).get("exclude") else {}
    audit.record(
        db,
        category="detection",
        action="analytic.tune_reset",
        actor=auth.actor,
        resource_type="analytic_rule",
        resource_id=a.id,
        details={"key": a.key},
    )
    await db.commit()
    return _analytic_out(a, await my_siems(db), (await _runs(db, "analytic", [a.id])).get(a.id))


class ExclusionsIn(BaseModel):
    src_ip: list[str] | None = Field(default=None, max_length=200)
    user: list[str] | None = Field(default=None, max_length=200)
    host: list[str] | None = Field(default=None, max_length=200)


@router.put("/analytics/{aid}/exclusions")
async def set_analytic_exclusions(
    aid: uuid.UUID,
    body: ExclusionsIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    """Replace the analytic's allowlist. Only its grouping fields can be excluded."""
    from vexora.threat_intelligence.detection import analytics

    a = await _analytic(db, aid)
    if a.kind == "noise":
        raise ValidationFailed("Noise analytics have no exclusions.")
    allowed = set(a.definition.get("group_by") or []) & set(analytics.EXCLUDABLE)
    new: dict[str, list[str]] = {}
    problems: list[str] = []
    for field, values in body.model_dump(exclude_none=True).items():
        vals = sorted({v.strip() for v in values if v and v.strip()})
        if not vals:
            continue
        if field not in allowed:
            problems.append(f"'{field}' is not a grouping field of this analytic")
            continue
        problems += [x for v in vals if (x := analytics.validate_exclusion(field, v))]
        new[field] = vals
    if sum(len(v) for v in new.values()) > analytics.MAX_EXCLUSIONS:
        problems.append(f"at most {analytics.MAX_EXCLUSIONS} exclusions per analytic")
    if problems:
        raise ValidationFailed("Invalid exclusions", details={"problems": problems})
    before = analytics.exclusions(a)
    params = {k: v for k, v in (a.params or {}).items() if k != "exclude"}
    a.params = {**params, **({"exclude": new} if new else {})}
    audit.record(
        db,
        category="detection",
        action="analytic.exclusions",
        actor=auth.actor,
        resource_type="analytic_rule",
        resource_id=a.id,
        details={"key": a.key, "before": before, "after": new},
    )
    await db.commit()
    return _analytic_out(a, await my_siems(db), (await _runs(db, "analytic", [a.id])).get(a.id))


# --------------------------------------------------------------------------- noise tuning


def _suggestion_out(t: Any, analytic: Any) -> dict[str, Any]:
    return {
        "id": t.id,
        "analytic": {"key": analytic.key, "title": analytic.title} if analytic else None,
        "title": t.title,
        "rule_id": t.rule_id,
        "asset": t.asset,
        "action": t.action,
        "detail": t.detail,
        "proposal": t.proposal,
        "status": t.status,
        "pattern_id": t.pattern_id,
        "first_seen": t.first_seen,
        "last_seen": t.last_seen,
        "decided_at": t.decided_at,
    }


@router.get("/tuning")
async def list_tuning(
    db: DB,
    _: AuthContext = Depends(require_permission("detection.read")),
    status: Annotated[str, Query(pattern=r"^(open|applied|dismissed)$")] = "open",
) -> list[dict[str, Any]]:
    from vexora.threat_intelligence.detection.models import AnalyticRule, TuningSuggestion

    rows = (
        await db.execute(
            select(TuningSuggestion, AnalyticRule)
            .join(AnalyticRule, AnalyticRule.id == TuningSuggestion.analytic_id)
            .where(TuningSuggestion.status == status)
            .order_by(TuningSuggestion.last_seen.desc())
            .limit(200)
        )
    ).all()
    return [_suggestion_out(t, a) for t, a in rows]


@router.post("/tuning/scan")
async def scan_tuning(
    db: DB, auth: AuthContext = Depends(require_permission("detection.read"))
) -> dict[str, Any]:
    """Run the noise analytics now (the worker also runs them every detection cycle)."""
    from vexora.threat_intelligence.detection import tuning

    found = await tuning.scan(db)
    await audit.record_now(
        category="detection",
        action="tuning.scan",
        actor=auth.actor,
        details={"found": found},
    )
    return {"found": found}


async def _open_suggestion(db: AsyncSession, sid: uuid.UUID) -> Any:
    from vexora.threat_intelligence.detection.models import TuningSuggestion

    t = await db.get(TuningSuggestion, sid)
    if t is None:
        raise NotFound("Suggestion not found")
    if t.status != "open":
        raise Conflict(f"This suggestion is already {t.status}.")
    return t


@router.post("/tuning/{sid}/apply")
async def apply_tuning(
    sid: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.read", "alerts.close")),
) -> dict[str, Any]:
    """Create the proposed false-positive triage pattern (expires after 30 days).

    Same permission as creating a pattern in Auto Triage (alerts.close).
    """
    from datetime import timedelta

    from vexora.soc_operations.triage import service as triage
    from vexora.soc_operations.triage.models import TriagePattern
    from vexora.threat_intelligence.detection.models import AnalyticRule

    t = await _open_suggestion(db, sid)
    if t.action != "pattern":
        raise Conflict("This suggestion is tuned at the rule itself; review it and dismiss it.")
    prop = t.proposal or {}
    criteria = {k: v for k, v in (prop.get("criteria") or {}).items() if v}
    problems = triage.validate(criteria)
    if problems:
        raise ValidationFailed("Invalid pattern", details={"problems": problems})
    now = utcnow()
    pat = TriagePattern(
        id=uuid.uuid4(),
        name=str(prop.get("name") or t.title)[:120],
        verdict="false_positive",
        criteria=criteria,
        note=prop.get("note"),
        enabled=True,
        origin="tuning",
        expires_at=now + timedelta(days=int(prop.get("expires_in_days") or 30)),
        created_by_id=auth.actor.user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(pat)
    t.status, t.pattern_id = "applied", pat.id
    t.decided_by_id, t.decided_at = auth.actor.user_id, now
    audit.record(
        db,
        category="alerts",
        action="triage.pattern_create",
        actor=auth.actor,
        resource_type="triage_pattern",
        resource_id=pat.id,
        details={"name": pat.name, "verdict": pat.verdict, "criteria": criteria, "from": "tuning"},
    )
    await db.commit()
    return _suggestion_out(t, await db.get(AnalyticRule, t.analytic_id))


@router.post("/tuning/{sid}/dismiss")
async def dismiss_tuning(
    sid: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.read", "alerts.close")),
) -> dict[str, Any]:
    from vexora.threat_intelligence.detection.models import AnalyticRule

    t = await _open_suggestion(db, sid)
    t.status, t.decided_by_id, t.decided_at = "dismissed", auth.actor.user_id, utcnow()
    audit.record(
        db,
        category="detection",
        action="tuning.dismiss",
        actor=auth.actor,
        resource_type="tuning_suggestion",
        resource_id=t.id,
        details={"title": t.title, "rule_id": t.rule_id, "asset": t.asset},
    )
    await db.commit()
    return _suggestion_out(t, await db.get(AnalyticRule, t.analytic_id))
