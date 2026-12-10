"""Detection engineering API: Sigma rule library, review, backtest, coverage, export."""

from __future__ import annotations

import time
import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, PermissionDenied, RateLimited, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_any_permission, require_permission
from vexora.core.identity.models import User
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.threat_intelligence.detection import service, sigma
from vexora.threat_intelligence.detection.models import DetectionRule, DetectionRuleVersion

router = APIRouter(prefix="/detection", tags=["detection"])
DB = Annotated[AsyncSession, Depends(get_db)]


class ContentIn(BaseModel):
    content: str = Field(min_length=10, max_length=sigma.MAX_BYTES)


class TransitionIn(BaseModel):
    action: Literal["submit", "approve", "reject", "deprecate", "reopen"]
    note: str | None = Field(default=None, max_length=2000)


class BacktestIn(BaseModel):
    connector_id: uuid.UUID
    hours: int = Field(default=24 * 7, ge=1, le=service.BACKTEST_MAX_HOURS)


class DraftIn(BaseModel):
    alert_id: uuid.UUID


async def _users(db: AsyncSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    ids_ = {i for i in ids if i}
    if not ids_:
        return {}
    rows = (
        await db.execute(select(User.id, User.full_name, User.email).where(User.id.in_(ids_)))
    ).all()
    return {i: (n or e) for i, n, e in rows}


def _out(r: DetectionRule, users: dict[uuid.UUID, str], full: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": r.id,
        "title": r.title,
        "status": r.status,
        "level": r.level,
        "logsource": r.logsource,
        "techniques": r.techniques,
        "tactics": r.tactics,
        "valid": bool(r.validation.get("ok")),
        "version": r.version,
        "origin": r.origin,
        "created_by": users.get(r.created_by_id) if r.created_by_id else None,
        "updated_by": users.get(r.updated_by_id) if r.updated_by_id else None,
        "reviewed_by": users.get(r.reviewed_by_id) if r.reviewed_by_id else None,
        "reviewed_at": r.reviewed_at,
        "created_at": r.created_at,
        "updated_at": r.updated_at,
        "backtest_hits": (r.last_backtest or {}).get("hits"),
        "enabled": r.enabled,
        "self_approved": bool(
            r.status == "approved" and r.reviewed_by_id and r.reviewed_by_id == r.updated_by_id
        ),
    }
    if full:
        from vexora.threat_intelligence.detection import evaluate

        d |= {
            "tests": r.tests or [],
            "test_results": evaluate.run_tests(r.content, r.tests or []) if r.tests else [],
            "content": r.content,
            "rule_uid": r.rule_uid,
            "validation": r.validation,
            "review_note": r.review_note,
            "origin_alert_id": r.origin_alert_id,
            "ai_notes": r.ai_notes,
            "last_backtest": r.last_backtest,
            "updated_by_id": r.updated_by_id,
        }
    return d


async def _get(db: AsyncSession, rid: uuid.UUID) -> DetectionRule:
    r = await db.get(DetectionRule, rid)
    if r is None:
        raise NotFound("Detection rule not found")
    return r


@router.get("/rules", response_model=Page[dict[str, Any]])
async def list_rules(
    db: DB,
    _: AuthContext = Depends(require_permission("detection.read")),
    pg: PageParams = Depends(page_params),
    status: Annotated[list[str] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    technique: Annotated[str | None, Query(pattern=r"^T\d{4}(\.\d{3})?$")] = None,
) -> Page[dict[str, Any]]:
    stmt = select(DetectionRule)
    if status:
        stmt = stmt.where(DetectionRule.status.in_(status))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(DetectionRule.title).like(like),
                func.lower(DetectionRule.content).like(like),
            )
        )
    if technique:
        stmt = stmt.where(cast(DetectionRule.techniques, Text).like(f'%"{technique}%'))
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(DetectionRule.updated_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    users = await _users(
        db, {u for r in rows for u in (r.created_by_id, r.updated_by_id, r.reviewed_by_id)}
    )
    return Page(
        items=[_out(r, users) for r in rows], total=total, page=pg.page, page_size=pg.page_size
    )


@router.post("/rules/validate")
async def validate_rule(
    body: ContentIn, _: AuthContext = Depends(require_permission("detection.read"))
) -> dict[str, Any]:
    v = sigma.validate(body.content)
    return {**v.as_dict(), "meta": v.meta}


@router.post("/rules", status_code=201)
async def create_rule(
    body: ContentIn, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    r = await service.create(db, auth.actor, body.content)
    await db.commit()
    return _out(r, await _users(db, {r.created_by_id}), full=True)


@router.get("/rules/{rid}")
async def get_rule(
    rid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("detection.read"))
) -> dict[str, Any]:
    r = await _get(db, rid)
    versions = (
        await db.scalars(
            select(DetectionRuleVersion)
            .where(DetectionRuleVersion.rule_id == rid)
            .order_by(DetectionRuleVersion.changed_at.desc())
            .limit(100)
        )
    ).all()
    users = await _users(
        db,
        {r.created_by_id, r.updated_by_id, r.reviewed_by_id} | {v.changed_by_id for v in versions},
    )
    from vexora.threat_intelligence.detection.library_router import _runs

    return {
        **_out(r, users, full=True),
        "run": (await _runs(db, "custom", [r.id])).get(r.id),
        "history": [
            {
                "version": v.version,
                "action": v.action,
                "status": v.status,
                "note": v.note,
                "by": users.get(v.changed_by_id) if v.changed_by_id else None,
                "at": v.changed_at,
                "content_changed": v.action in ("created", "edited"),
            }
            for v in versions
        ],
    }


@router.get("/rules/{rid}/versions/{version}")
async def get_version(
    rid: uuid.UUID,
    version: int,
    db: DB,
    _: AuthContext = Depends(require_permission("detection.read")),
) -> dict[str, Any]:
    v = await db.scalar(
        select(DetectionRuleVersion)
        .where(DetectionRuleVersion.rule_id == rid, DetectionRuleVersion.version == version)
        .order_by(DetectionRuleVersion.changed_at)
        .limit(1)
    )
    if v is None:
        raise NotFound("Version not found")
    return {"version": v.version, "content": v.content}


@router.put("/rules/{rid}")
async def update_rule(
    rid: uuid.UUID,
    body: ContentIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    await service.update(db, auth.actor, await _get(db, rid), body.content)
    await db.commit()
    return await get_rule(rid, db, auth)


@router.post("/rules/{rid}/copy", status_code=201)
async def copy_rule(
    rid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> dict[str, Any]:
    r = await service.copy(db, auth.actor, await _get(db, rid))
    await db.commit()
    return {"id": r.id}


@router.delete("/rules/{rid}", status_code=204)
async def delete_rule(
    rid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("detection.manage"))
) -> Response:
    await service.delete(db, auth.actor, await _get(db, rid))
    await db.commit()
    return Response(status_code=204)


@router.post("/rules/{rid}/transition")
async def transition_rule(
    rid: uuid.UUID,
    body: TransitionIn,
    db: DB,
    auth: AuthContext = Depends(require_any_permission("detection.manage", "detection.approve")),
) -> dict[str, Any]:
    await service.transition(
        db, auth.actor, await _get(db, rid), body.action, body.note, auth.permissions
    )
    await db.commit()
    return await get_rule(rid, db, auth)


@router.get("/backtest-connectors")
async def backtest_connectors(
    db: DB, _: AuthContext = Depends(require_permission("detection.manage"))
) -> list[dict[str, Any]]:
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.detection import runner

    rows = (
        await db.scalars(select(Connector).where(Connector.kind == "siem").order_by(Connector.name))
    ).all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "vendor": runner.vendor_of(c),
            "validated": bool((c.last_test_result or {}).get("ok")),
        }
        for c in rows
        if runner.vendor_of(c)
    ]


VENDOR_NOTES = {
    "splunk": "Field names follow the Splunk Add-on for Microsoft Windows (pySigma "
    "splunk_windows pipeline); searched in the connector's detection indexes.",
    "qradar": "Uses Microsoft Windows Security Event Log DSM properties; custom event "
    "properties (e.g. Process CommandLine) must exist and be enabled in QRadar.",
    "sentinel": "Uses the ASIM parser or table named at the start of the query; it must be "
    "deployed in the workspace.",
}


@router.post("/rules/{rid}/backtest")
async def backtest_rule(
    rid: uuid.UUID,
    body: BacktestIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    """Read-only: runs the converted query over a past window. Nothing is deployed."""
    from vexora.integrations.connectors import service as integrations
    from vexora.integrations.connectors import tls
    from vexora.integrations.connectors.base import ConnectorError
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.detection import executors, runner
    from vexora.threat_intelligence.hunting import service as hunting

    if not await request.app.state.rate_limiter.hit(f"backtest:{auth.user.id}", 30, 600):
        raise RateLimited("Too many backtests. Try again in a few minutes.")
    r = await _get(db, rid)
    if not r.validation.get("ok"):
        raise ValidationFailed("Fix the rule's validation errors before a backtest.")
    c = await db.get(Connector, body.connector_id)
    if c is None or c.kind != "siem":
        raise NotFound("Connector not found.")
    vendor = runner.vendor_of(c)
    if vendor is None:
        raise ValidationFailed("Backtests are not supported for this connector.")
    if not (c.last_test_result or {}).get("ok"):
        raise ValidationFailed("Run a successful connection test on this connector first.")
    support, compiled = sigma.analyze(r.content)
    if not support.get(vendor, {}).get("ok"):
        raise ValidationFailed(
            f"This rule cannot run on {c.name}: {support.get(vendor, {}).get('reason')}.",
            code="backtest_unsupported",
        )
    query = compiled[vendor]
    need = support[vendor].get("needs")
    if vendor in runner.LUCENE:
        notes = sigma.convert(r.content, vendor)[1]
        if need == "any":
            notes.append(
                f"Keyword rule: searched as phrases in {sigma.RAW_LOG_FIELD[vendor]} only."
            )
    else:
        notes = [VENDOR_NOTES[vendor]]
    end = utcnow()
    start = end - timedelta(hours=body.hours)
    cfg = integrations.spec_of(c).config_model.model_validate(c.config)
    info = (c.cursor or {}).get("detection_data") or {}
    adapter = integrations.build_adapter(c)
    rows: list[dict[str, Any]] = []
    sample: list[dict[str, Any]] = []
    error, truncated, duration = None, False, None
    t0 = time.monotonic()
    try:
        if vendor in runner.LUCENE:
            rows, truncated, duration = await hunting.run(
                adapter,
                c,
                cfg,
                query=query,
                start=start,
                end=end,
                limit=200,
                index=runner.event_index(c, cfg, info),
                allow_leading_wildcard=True,
                default_field=sigma.RAW_LOG_FIELD[vendor] if need == "any" else None,
            )
            sample = hunting.stored(rows[:10])
        else:
            if vendor == "splunk":
                rows = await executors.splunk_run(adapter, cfg, query, start, end)
            elif vendor == "sentinel":
                rows = await executors.sentinel_run(adapter, query, start, end)
            else:
                rows = await executors.qradar_run(adapter, query, start, end)
            truncated = len(rows) >= executors.ROW_LIMIT
            rows = rows[: executors.ROW_LIMIT - 1]
            duration = int((time.monotonic() - t0) * 1000)
            for row in rows[:10]:
                ref = executors.row_ref(vendor, row)
                a = executors.canonical(vendor, c.product, row, ref)
                sample.append(
                    {"time": a.event_time.isoformat(), "host": a.asset, "title": None, "ref": ref}
                )
    except (ConnectorError, tls.TLSPinMismatch, executors.RuleQueryError) as exc:
        error = str(exc)[:1000]
    finally:
        await adapter.aclose()
    r.last_backtest = {
        "connector": c.name,
        "connector_id": str(c.id),
        "vendor": vendor,
        "query": query,
        "notes": notes,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "hits": None if error else len(rows),
        "truncated": truncated,
        "error": error,
        "duration_ms": duration,
        "sample": sample,
        "rule_version": r.version,
        "at": utcnow().isoformat(),
        "by": auth.user.email,
    }
    audit.record(
        db,
        category="detection",
        action="detection_rule.backtest",
        actor=auth.actor,
        resource_type="detection_rule",
        resource_id=r.id,
        details={
            "connector": c.name,
            "hours": body.hours,
            "hits": r.last_backtest["hits"],
            "error": error,
        },
    )
    await db.commit()
    return r.last_backtest


@router.post("/rules/draft-from-alert", status_code=201)
async def draft_from_alert(
    body: DraftIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(
        require_permission("detection.manage", "ai.execute", "alerts.read")
    ),
) -> dict[str, Any]:
    """AI-drafted Sigma rule (one billed model call). Stored as an unreviewed draft."""
    from vexora.ai_intelligence.llm.gateway import LLMBudgetExceeded, LLMCallFailed, LLMUnavailable
    from vexora.soc_operations.alerts.models import Alert

    if not await request.app.state.rate_limiter.hit(f"detdraft:{auth.user.id}", 10, 600):
        raise RateLimited("Too many AI drafts. Try again in a few minutes.")
    alert = await db.get(Alert, body.alert_id)
    if alert is None:
        raise NotFound("Alert not found")
    try:
        r = await service.draft_from_alert(db, auth.actor, alert)
    except LLMUnavailable as exc:
        raise ValidationFailed(str(exc), code="llm_unavailable") from exc
    except LLMBudgetExceeded as exc:
        raise RateLimited(str(exc)) from exc
    except LLMCallFailed as exc:
        raise ValidationFailed(str(exc), code="llm_failed") from exc
    await db.commit()
    return _out(r, await _users(db, {r.created_by_id}), full=True)


class EnabledIn(BaseModel):
    enabled: bool


class FixtureIn(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    expect: Literal["match", "no_match"]
    event: dict[str, Any]


class FixturesIn(BaseModel):
    tests: list[FixtureIn] = Field(max_length=20)


class EvaluateIn(BaseModel):
    content: str = Field(min_length=10, max_length=sigma.MAX_BYTES)
    tests: list[FixtureIn] = Field(max_length=20)


@router.put("/rules/{rid}/tests")
async def set_rule_tests(
    rid: uuid.UUID,
    body: FixturesIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    await service.set_tests(
        db, auth.actor, await _get(db, rid), [t.model_dump() for t in body.tests]
    )
    await db.commit()
    return await get_rule(rid, db, auth)


@router.post("/rules/evaluate")
async def evaluate_rule(
    body: EvaluateIn, _: AuthContext = Depends(require_permission("detection.read"))
) -> list[dict[str, Any]]:
    """Run fixtures against unsaved rule content (nothing is stored)."""
    from vexora.threat_intelligence.detection import evaluate

    return evaluate.run_tests(body.content, [t.model_dump() for t in body.tests])


@router.post("/rules/{rid}/enabled")
async def set_rule_enabled(
    rid: uuid.UUID,
    body: EnabledIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.manage")),
) -> dict[str, Any]:
    """Run an approved custom rule on schedule against the SIEM (read-only queries)."""
    r = await _get(db, rid)
    if body.enabled and r.status != "approved":
        raise ValidationFailed("Only approved rules can be enabled.", code="rule_not_approved")
    if r.enabled != body.enabled:
        r.enabled = body.enabled
        r.enabled_by_id = auth.user.id if body.enabled else None
        r.enabled_at = utcnow() if body.enabled else None
        service._version(db, r, auth.actor, "enabled" if body.enabled else "disabled")
        service._audit(db, auth.actor, r, "enable" if body.enabled else "disable")
        await db.commit()
    return await get_rule(rid, db, auth)


@router.get("/hits", response_model=Page[dict[str, Any]])
async def list_hits(
    db: DB,
    _: AuthContext = Depends(require_permission("detection.read")),
    pg: PageParams = Depends(page_params),
    rule_kind: Literal["library", "custom"] | None = None,
    rule_id: uuid.UUID | None = None,
) -> Page[dict[str, Any]]:
    from vexora.threat_intelligence.detection.models import DetectionHit

    stmt = select(DetectionHit)
    if rule_kind:
        stmt = stmt.where(DetectionHit.rule_kind == rule_kind)
    if rule_id:
        stmt = stmt.where(DetectionHit.rule_id == rule_id)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(DetectionHit.created_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            {
                "id": h.id,
                "rule_kind": h.rule_kind,
                "rule_id": h.rule_id,
                "rule_title": h.rule_title,
                "rule_author": h.rule_author,
                "rule_level": h.rule_level,
                "alert_id": h.alert_id,
                "created_alert": h.created_alert,
                "event_time": h.event_time,
                "at": h.created_at,
            }
            for h in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/export")
async def export_rules(
    db: DB, auth: AuthContext = Depends(require_permission("detection.read"))
) -> Response:
    rules = (
        await db.scalars(
            select(DetectionRule)
            .where(DetectionRule.status == "approved")
            .order_by(DetectionRule.title)
        )
    ).all()
    await audit.record_now(
        category="detection",
        action="detection_rule.export",
        actor=auth.actor,
        details={"rules": len(rules)},
    )
    return Response(
        service.export_bundle(list(rules)),
        media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="vexora-approved-sigma-rules.yml"'},
    )


@router.get("/coverage")
async def coverage(
    db: DB,
    auth: AuthContext = Depends(require_permission("detection.read")),
    days: int = Query(default=90, ge=1, le=365),
    scope: Literal["sighted", "all", "target"] = "sighted",
    target: Annotated[str | None, Query(max_length=300)] = None,
) -> dict[str, Any]:
    from vexora.threat_intelligence.detection.coverage import build

    if scope == "target" and not target:
        raise ValidationFailed("Choose a sector, country or region for this scope.")
    with_ti = "threat_intel.read" in auth.permissions
    if scope != "all" and not with_ti:
        raise PermissionDenied("Actor-based coverage scopes require threat_intel.read.")
    return await build(db, days=days, scope=scope, target=target, with_ti=with_ti)
