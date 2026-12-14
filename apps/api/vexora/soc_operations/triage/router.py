"""Auto Triage: the pipeline every alert goes through, with real counts, and its pattern memory.

Pipeline (in order):
  0. Ingest        connectors normalise alerts from SIEM / EDR / firewall sources
  1. Patterns      analyst-curated known false positives (auto-closed) and true positives
                   (always sent to AI triage); critical alerts are never auto-closed
  2. Threshold     below the connector's orchestration severity: kept, not orchestrated
  3. Correlation   entities linked across alerts (same transaction as ingest)
  4. AI triage     the orchestrator's triage analyst: rule evidence + AI verdict
  5. Escalation    investigation / incident when the triage says so
Every figure below is counted from stored alerts and orchestration runs.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import NotFound, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.soc_operations.triage import service
from vexora.soc_operations.triage.models import TriagePattern

router = APIRouter(prefix="/triage", tags=["triage"])
DB = Annotated[AsyncSession, Depends(get_db)]
READ = require_permission("alerts.read")
MANAGE = require_permission("alerts.close")


class Criteria(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str | None = Field(default=None, max_length=64)
    title_contains: str | None = Field(default=None, max_length=200)
    asset: str | None = Field(default=None, max_length=255)
    source_vendor: str | None = Field(default=None, max_length=32)
    entity: str | None = Field(default=None, max_length=255)


class PatternIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    verdict: Literal["false_positive", "true_positive"]
    criteria: Criteria
    note: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    expires_in_days: int | None = Field(default=None, ge=1, le=365)
    source_alert_id: uuid.UUID | None = None


class PreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["false_positive", "true_positive"]
    criteria: Criteria


def _pattern(p: TriagePattern) -> dict[str, Any]:
    return {
        "id": str(p.id),
        "name": p.name,
        "verdict": p.verdict,
        "criteria": p.criteria,
        "note": p.note,
        "enabled": p.enabled,
        "origin": p.origin,
        "source_alert_id": str(p.source_alert_id) if p.source_alert_id else None,
        "expires_at": p.expires_at,
        "hits": p.hits,
        "last_hit_at": p.last_hit_at,
        "created_at": p.created_at,
    }


def _criteria(c: Criteria) -> dict[str, Any]:
    out = {k: v.strip() for k, v in c.model_dump().items() if v and v.strip()}
    problems = service.validate(out)
    if problems:
        raise ValidationFailed("Invalid pattern", details={"problems": problems})
    return out


# --------------------------------------------------------------------------- overview


@router.get("/overview")
async def overview(
    db: DB, auth: AuthContext = Depends(READ), days: int = Query(7, ge=1, le=90)
) -> dict[str, Any]:
    from vexora.ai_intelligence.orchestration.models import OrchestrationRun, OrchestrationStep
    from vexora.soc_operations.alerts.models import Alert

    since = utcnow() - timedelta(days=days)
    recent = Alert.ingested_at >= since
    total = int(await db.scalar(select(func.count()).select_from(Alert).where(recent)) or 0)
    by_method = dict(
        (
            await db.execute(
                select(Alert.triage_method, func.count())
                .where(recent)
                .group_by(Alert.triage_method)
            )
        ).all()
    )
    by_source = [
        {"vendor": v, "alerts": int(n)}
        for v, n in (
            await db.execute(
                select(Alert.source_vendor, func.count())
                .where(recent)
                .group_by(Alert.source_vendor)
                .order_by(func.count().desc())
            )
        ).all()
    ]
    by_status = dict(
        (
            await db.execute(
                select(Alert.status, func.count()).where(recent).group_by(Alert.status)
            )
        ).all()
    )
    # AI triage outcomes of the runs started for these alerts
    steps = (
        await db.execute(
            select(OrchestrationStep.output, OrchestrationRun.escalated)
            .join(OrchestrationRun, OrchestrationRun.id == OrchestrationStep.run_id)
            .where(
                OrchestrationStep.agent_key == "triage_analyst",
                OrchestrationStep.status == "succeeded",
                OrchestrationRun.created_at >= since,
            )
        )
    ).all()
    assessments: dict[str, int] = {}
    verdicts: dict[str, int] = {}
    ai_used = escalated = 0
    confidences: list[float] = []
    for out, esc in steps:
        out = out or {}
        a = str(out.get("assessment") or "unknown")
        assessments[a] = assessments.get(a, 0) + 1
        ai = out.get("ai_assessment") or {}
        if out.get("ai_used"):
            ai_used += 1
        if ai.get("verdict"):
            verdicts[ai["verdict"]] = verdicts.get(ai["verdict"], 0) + 1
        conf = ai.get("confidence")
        if isinstance(conf, (int, float)):
            confidences.append(float(conf))
        elif isinstance(conf, str):
            confidences.append({"high": 0.9, "medium": 0.6, "low": 0.3}.get(conf, 0.0))
        escalated += 1 if esc else 0
    last_run = await db.scalar(
        select(func.max(OrchestrationRun.created_at)).where(
            OrchestrationRun.trigger_type == "event"
        )
    )
    from vexora.soc_operations.incidents.models import Incident

    promoted = int(by_method.get("prescore", 0))
    auto_tickets = int(
        await db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.created_at >= since, Incident.title.like("[Auto-triage]%"))
        )
        or 0
    )
    bucket = func.width_bucket(Alert.prescore, 0, 101, 4)
    pre = dict(
        (
            await db.execute(
                select(bucket, func.count())
                .where(recent, Alert.prescore.is_not(None))
                .group_by(bucket)
            )
        ).all()
    )
    fp = int(by_method.get("fp_pattern", 0))
    tp = int(by_method.get("tp_pattern", 0))
    below = int(by_method.get("below_threshold", 0))
    orch = int(by_method.get("orchestrated", 0)) + tp
    unrecorded = int(
        await db.scalar(
            select(func.count())
            .select_from(Alert)
            .where(recent, Alert.triage_method.is_(None), Alert.connector_id.is_not(None))
        )
        or 0
    )
    other = int(by_method.get(None, 0)) - unrecorded
    return {
        "days": days,
        "received": total,
        "stages": [
            {
                "key": "ingest",
                "label": "Ingest",
                "count": total,
                "detail": "normalised from connected sources",
            },
            {
                "key": "patterns",
                "label": "Known patterns",
                "count": fp + tp,
                "detail": f"{fp} auto-closed as false positive, {tp} forced to AI triage",
            },
            {
                "key": "threshold",
                "label": "Severity threshold",
                "count": below,
                "detail": "below the orchestration threshold: kept for search and hunting",
            },
            {
                "key": "ai_triage",
                "label": "AI triage",
                "count": len(steps),
                "detail": f"{ai_used} with an AI verdict, the rest rule-based",
            },
            {
                "key": "escalation",
                "label": "Escalated",
                "count": escalated,
                "detail": "sent on to investigation",
            },
        ],
        "methods": {
            "fp_pattern": fp,
            "tp_pattern": tp,
            "below_threshold": below,
            "orchestrated": int(by_method.get("orchestrated", 0)),
            "run_limit": int(by_method.get("run_limit", 0)),
            "other_sources": other,
            "unrecorded": unrecorded,
            "prescore": promoted,
        },
        "orchestrated": orch,
        "assessments": assessments,
        "verdicts": verdicts,
        "ai_used": ai_used,
        "avg_confidence": round(sum(confidences) / len(confidences), 2) if confidences else None,
        "dispositions": {k: int(v) for k, v in by_status.items()},
        "by_source": by_source,
        "prescore_bands": {
            label: int(pre.get(i, 0))
            for i, label in ((1, "0-24"), (2, "25-49"), (3, "50-74"), (4, "75-100"))
        },
        "auto_tickets": auto_tickets,
        "last_triage_at": last_run,
        "patterns": {
            "enabled": int(
                await db.scalar(
                    select(func.count())
                    .select_from(TriagePattern)
                    .where(TriagePattern.enabled.is_(True))
                )
                or 0
            ),
        },
    }


@router.get("/history")
async def history(
    db: DB,
    auth: AuthContext = Depends(READ),
    method: str | None = Query(None, max_length=24),
    limit: int = Query(50, ge=1, le=200),
) -> list[dict[str, Any]]:
    from vexora.soc_operations.alerts.models import Alert

    q = select(Alert).where(Alert.triage_method.is_not(None))
    if method:
        q = q.where(Alert.triage_method == method)
    rows = (await db.scalars(q.order_by(Alert.ingested_at.desc()).limit(limit))).all()
    pids = {a.triage_pattern_id for a in rows if a.triage_pattern_id}
    names = (
        dict(
            (
                await db.execute(
                    select(TriagePattern.id, TriagePattern.name).where(TriagePattern.id.in_(pids))
                )
            ).all()
        )
        if pids
        else {}
    )
    return [
        {
            "id": str(a.id),
            "title": a.title,
            "severity": a.severity,
            "asset": a.asset,
            "source": a.source_vendor,
            "rule_id": a.rule_id,
            "status": a.status,
            "method": a.triage_method,
            "prescore": a.prescore,
            "prescore_reasons": a.prescore_reasons,
            "pattern": names.get(a.triage_pattern_id),
            "run_id": str(a.orchestration_run_id) if a.orchestration_run_id else None,
            "ingested_at": a.ingested_at,
        }
        for a in rows
    ]


# --------------------------------------------------------------------------- patterns


@router.get("/patterns")
async def patterns(db: DB, auth: AuthContext = Depends(READ)) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(TriagePattern).order_by(TriagePattern.created_at.desc()))).all()
    return [_pattern(p) for p in rows]


@router.post("/patterns/preview")
async def preview(body: PreviewIn, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    """Exact count of what the pattern would have matched in the last 7 days (no change)."""
    from vexora.soc_operations.alerts.models import Alert

    crit = _criteria(body.criteria)
    conds = [Alert.ingested_at >= utcnow() - timedelta(days=7)]
    if crit.get("rule_id"):
        conds.append(Alert.rule_id == crit["rule_id"])
    if crit.get("title_contains"):
        conds.append(Alert.title.ilike(f"%{_like(crit['title_contains'])}%", escape="\\"))
    if crit.get("source_vendor"):
        conds.append(func.lower(Alert.source_vendor) == crit["source_vendor"].lower())
    if crit.get("asset"):
        pattern = _like(crit["asset"]).replace("*", "%").replace("?", "_")
        conds.append(Alert.asset.ilike(pattern, escape="\\"))
    if crit.get("entity"):
        conds.append(Alert.entities.contains([{"value": crit["entity"]}]))
    sev = {
        s: int(n)
        for s, n in (
            await db.execute(
                select(Alert.severity, func.count()).where(*conds).group_by(Alert.severity)
            )
        ).all()
    }
    total = sum(sev.values())
    spared = sev.get("critical", 0) if body.verdict == "false_positive" else 0
    samples = (
        await db.scalars(select(Alert).where(*conds).order_by(Alert.ingested_at.desc()).limit(5))
    ).all()
    return {
        "matched_7d": total,
        "by_severity": sev,
        "critical_kept": spared,
        "would_close": total - spared if body.verdict == "false_positive" else 0,
        "samples": [
            {
                "id": str(a.id),
                "title": a.title,
                "asset": a.asset,
                "severity": a.severity,
                "status": a.status,
            }
            for a in samples
        ],
        "capped": False,
    }


def _like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")


@router.post("/patterns", status_code=status.HTTP_201_CREATED)
async def create(body: PatternIn, db: DB, auth: AuthContext = Depends(MANAGE)) -> dict[str, Any]:
    p = TriagePattern(
        id=uuid.uuid4(),
        name=body.name.strip(),
        verdict=body.verdict,
        criteria=_criteria(body.criteria),
        note=body.note,
        enabled=body.enabled,
        origin="from_alert" if body.source_alert_id else "analyst",
        source_alert_id=body.source_alert_id,
        expires_at=utcnow() + timedelta(days=body.expires_in_days)
        if body.expires_in_days
        else None,
        created_by_id=auth.actor.user_id,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    db.add(p)
    audit.record(
        db,
        category="alerts",
        action="triage.pattern_create",
        actor=auth.actor,
        resource_type="triage_pattern",
        resource_id=p.id,
        details={"name": p.name, "verdict": p.verdict, "criteria": p.criteria},
    )
    await db.commit()
    return _pattern(p)


@router.put("/patterns/{pid}")
async def update(
    pid: uuid.UUID, body: PatternIn, db: DB, auth: AuthContext = Depends(MANAGE)
) -> dict[str, Any]:
    p = await db.get(TriagePattern, pid)
    if p is None:
        raise NotFound("Pattern not found")
    before = _pattern(p)
    p.name, p.verdict, p.criteria = body.name.strip(), body.verdict, _criteria(body.criteria)
    p.note, p.enabled, p.updated_at = body.note, body.enabled, utcnow()
    if body.expires_in_days:
        p.expires_at = utcnow() + timedelta(days=body.expires_in_days)
    audit.record(
        db,
        category="alerts",
        action="triage.pattern_update",
        actor=auth.actor,
        resource_type="triage_pattern",
        resource_id=p.id,
        details={
            "before": {k: before[k] for k in ("verdict", "criteria", "enabled")},
            "after": {"verdict": p.verdict, "criteria": p.criteria, "enabled": p.enabled},
        },
    )
    await db.commit()
    return _pattern(p)


@router.delete("/patterns/{pid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete(pid: uuid.UUID, db: DB, auth: AuthContext = Depends(MANAGE)) -> None:
    p = await db.get(TriagePattern, pid)
    if p is None:
        raise NotFound("Pattern not found")
    audit.record(
        db,
        category="alerts",
        action="triage.pattern_delete",
        actor=auth.actor,
        resource_type="triage_pattern",
        resource_id=p.id,
        details={"name": p.name, "verdict": p.verdict, "hits": p.hits},
    )
    await db.delete(p)
    await db.commit()


@router.get("/settings")
async def get_settings(db: DB, auth: AuthContext = Depends(READ)) -> dict[str, Any]:
    from vexora.soc_operations.triage.settings import load

    return await load(db)


@router.put("/settings")
async def put_settings(
    body: dict[str, Any],
    db: DB,
    auth: AuthContext = Depends(require_permission("alerts.close", "incidents.create")),
) -> dict[str, Any]:
    from pydantic import ValidationError

    from vexora.core.settings.models import SystemSetting
    from vexora.soc_operations.triage.settings import KEY, TriageSettings

    try:
        value = TriageSettings.model_validate(body).model_dump()
    except ValidationError as exc:
        raise ValidationFailed(
            "Invalid settings", details={"problems": [e["msg"] for e in exc.errors()]}
        ) from exc
    row = await db.get(SystemSetting, KEY)
    if row is None:
        db.add(SystemSetting(key=KEY, value=value, updated_by_id=auth.actor.user_id))
    else:
        row.value, row.updated_by_id = value, auth.actor.user_id
    audit.record(
        db,
        category="alerts",
        action="triage.settings_update",
        actor=auth.actor,
        resource_type="triage_settings",
        resource_id=KEY,
        details=value,
    )
    await db.commit()
    return value
