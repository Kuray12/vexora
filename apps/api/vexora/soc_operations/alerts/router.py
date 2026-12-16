from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration.models import OrchestrationRun, OrchestrationStep
from vexora.api.errors import NotFound, PermissionDenied
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import CLOSED, SEVERITIES, STATUSES, UNRESOLVED, Alert

router = APIRouter(prefix="/alerts", tags=["alerts"])
DB = Annotated[AsyncSession, Depends(get_db)]


class AlertOut(BaseModel):
    id: uuid.UUID
    connector_id: uuid.UUID | None
    connector_name: str | None
    source_vendor: str
    source_product: str
    source_event_id: str
    source_ref: str
    source_alert_id: str | None
    event_time: datetime
    event_time_raw: str | None
    ingested_at: datetime
    severity: str
    source_severity: str
    source_level: int | None
    title: str
    rule_id: str | None
    rule_groups: list[str]
    category: str
    signals: list[str]
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    entities: list[dict[str, str]]
    asset: str | None
    status: str
    status_updated_at: datetime | None
    status_reason: str | None
    orchestration_run_id: uuid.UUID | None
    orchestration_status: str | None
    orchestration_note: str | None
    triage: dict[str, Any] | None = None  # summary of the triage step, when it ran
    triage_method: str | None = None
    prescore: int | None = None
    prescore_reasons: list[str] | None = None


class AlertDetailOut(AlertOut):
    raw: dict[str, Any]
    raw_truncated: bool


def _triage_summary(out: dict[str, Any] | None) -> dict[str, Any] | None:
    if not out:
        return None
    ai = out.get("ai_assessment") or {}
    return {
        "assessment": out.get("assessment"),
        "ai_used": bool(out.get("ai_used")),
        "verdict": ai.get("verdict"),
        "confidence": ai.get("confidence"),
        "summary": out.get("summary"),
    }


def _out(
    a: Alert,
    names: dict[uuid.UUID, str],
    run_status: dict[uuid.UUID, str],
    detail: bool = False,
    triage: dict[uuid.UUID, dict[str, Any]] | None = None,
) -> Any:
    data = {k: getattr(a, k) for k in AlertOut.model_fields if hasattr(a, k)}
    data["triage"] = (
        _triage_summary((triage or {}).get(a.orchestration_run_id))
        if a.orchestration_run_id
        else None
    )
    data["connector_name"] = names.get(a.connector_id) if a.connector_id else None
    data["orchestration_status"] = (
        run_status.get(a.orchestration_run_id) if a.orchestration_run_id else None
    )
    if detail:
        return AlertDetailOut(**data, raw=a.raw, raw_truncated=a.raw_truncated)
    return AlertOut(**data)


async def _lookups(
    db: AsyncSession, alerts: list[Alert]
) -> tuple[dict[uuid.UUID, str], dict[uuid.UUID, str]]:
    names = dict((await db.execute(select(Connector.id, Connector.name))).all())
    run_ids = [a.orchestration_run_id for a in alerts if a.orchestration_run_id]
    statuses = (
        dict(
            (
                await db.execute(
                    select(OrchestrationRun.id, OrchestrationRun.status).where(
                        OrchestrationRun.id.in_(run_ids)
                    )
                )
            ).all()
        )
        if run_ids
        else {}
    )
    return names, statuses


async def _triage_outputs(db: AsyncSession, alerts: list[Alert]) -> dict[uuid.UUID, dict[str, Any]]:
    run_ids = [a.orchestration_run_id for a in alerts if a.orchestration_run_id]
    if not run_ids:
        return {}
    rows = await db.execute(
        select(OrchestrationStep.run_id, OrchestrationStep.output).where(
            OrchestrationStep.run_id.in_(run_ids),
            OrchestrationStep.agent_key == "triage_analyst",
            OrchestrationStep.status == "succeeded",
        )
    )
    return {rid: out for rid, out in rows.all() if out}


@router.get("", response_model=Page[AlertOut])
async def list_alerts(
    db: DB,
    _: AuthContext = Depends(require_permission("alerts.read")),
    pg: PageParams = Depends(page_params),
    severity: Annotated[list[str] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    connector_id: uuid.UUID | None = None,
    category: Annotated[str | None, Query(max_length=32)] = None,
    status: Annotated[list[str] | None, Query()] = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Page[AlertOut]:
    stmt = select(Alert)
    if severity:
        stmt = stmt.where(Alert.severity.in_([s for s in severity if s in SEVERITIES]))
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(Alert.title.ilike(like), Alert.rule_id.ilike(like), Alert.asset.ilike(like))
        )
    if connector_id:
        stmt = stmt.where(Alert.connector_id == connector_id)
    if category:
        stmt = stmt.where(Alert.category == category)
    if status:
        wanted = [s for s in status if s in STATUSES]
        if "unresolved" in status:
            wanted += list(UNRESOLVED)
        stmt = stmt.where(Alert.status.in_(wanted))
    if since:
        stmt = stmt.where(Alert.event_time >= since)
    if until:
        stmt = stmt.where(Alert.event_time < until)
    total = await audit.count(db, stmt)
    rows = list(
        (
            await db.scalars(
                stmt.order_by(Alert.event_time.desc(), Alert.id)
                .offset(pg.offset)
                .limit(pg.page_size)
            )
        ).all()
    )
    names, statuses = await _lookups(db, rows)
    triage = await _triage_outputs(db, rows)
    return Page(
        items=[_out(a, names, statuses, triage=triage) for a in rows],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


@router.get("/stats")
async def alert_stats(
    db: DB,
    _: AuthContext = Depends(require_permission("alerts.read")),
    hours: Annotated[int, Query(ge=0, le=24 * 31)] = 24,  # 0 = all time
) -> dict[str, Any]:
    window = (Alert.event_time >= utcnow() - timedelta(hours=hours)) if hours else True
    by_sev = dict(
        (
            await db.execute(
                select(Alert.severity, func.count()).where(window).group_by(Alert.severity)
            )
        ).all()
    )
    by_status = dict(
        (
            await db.execute(
                select(Alert.status, func.count()).where(window).group_by(Alert.status)
            )
        ).all()
    )
    orchestrated = await db.scalar(
        select(func.count())
        .select_from(Alert)
        .where(window, Alert.orchestration_run_id.is_not(None))
    )
    return {
        "hours": hours,
        "by_severity": {s: int(by_sev.get(s, 0)) for s in SEVERITIES},
        "by_status": {s: int(by_status.get(s, 0)) for s in STATUSES},
        "unresolved": int(sum(by_status.get(s, 0) for s in UNRESOLVED)),
        "total": int(sum(by_sev.values())),
        "orchestrated": int(orchestrated or 0),
    }


class StatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["new", "investigating", "triaged", "resolved", "false_positive"]
    reason: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _reason(self) -> StatusIn:
        self.reason = (self.reason or "").strip() or None
        if self.status == "false_positive" and (not self.reason or len(self.reason) < 3):
            raise ValueError("a reason is required when marking an alert as a false positive")
        return self


class BulkStatusIn(StatusIn):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=200)


def _check_close(auth: AuthContext, current: list[str], target: str) -> None:
    # Closing (resolved / false positive) or reopening a closed alert needs alerts.close.
    if (
        target in CLOSED or any(s in CLOSED for s in current)
    ) and "alerts.close" not in auth.permissions:
        raise PermissionDenied("Closing or reopening alerts requires the alerts.close permission.")


async def _apply_status(
    db: AsyncSession, auth: AuthContext, ids: list[uuid.UUID], body: StatusIn
) -> list[Alert]:
    rows = list((await db.scalars(select(Alert).where(Alert.id.in_(ids)))).all())
    if len(rows) != len(set(ids)):
        raise NotFound("One or more alerts were not found.")
    _check_close(auth, [a.status for a in rows], body.status)
    changed = [a for a in rows if a.status != body.status]
    if changed:
        await db.execute(
            update(Alert)
            .where(Alert.id.in_([a.id for a in changed]))
            .values(
                status=body.status,
                status_updated_at=utcnow(),
                status_updated_by_id=auth.user.id,
                status_reason=body.reason,
            )
        )
        audit.record(
            db,
            category="alerts",
            action="alert.status_change",
            actor=auth.actor,
            resource_type="alert",
            resource_id=changed[0].id if len(changed) == 1 else None,
            details={
                "to": body.status,
                "reason": body.reason,
                "count": len(changed),
                "alerts": [{"id": str(a.id), "from": a.status} for a in changed],
            },
        )
        await db.commit()
        if body.status == "investigating":
            from vexora.soc_operations.investigations.auto_case import ensure_cases_per_asset

            # an alert an analyst investigates belongs to a case (existing or new); a bulk
            # change applies that rule per alert/asset and never merges unrelated alerts
            await ensure_cases_per_asset(
                db,
                [a.id for a in changed],
                origin="analyst",
                reason=f"Alert set to investigating by {auth.user.email}.",
                actor=auth.actor,
            )
    return rows


@router.post("/status")
async def bulk_status(
    body: BulkStatusIn, db: DB, auth: AuthContext = Depends(require_permission("alerts.update"))
) -> dict[str, Any]:
    rows = await _apply_status(db, auth, body.ids, body)
    return {"updated": len(rows), "status": body.status}


@router.patch("/{alert_id}/status", response_model=AlertOut)
async def set_status(
    alert_id: uuid.UUID,
    body: StatusIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("alerts.update")),
) -> AlertOut:
    await _apply_status(db, auth, [alert_id], body)
    a = await db.get(Alert, alert_id, populate_existing=True)
    assert a is not None
    names, statuses = await _lookups(db, [a])
    return _out(a, names, statuses, triage=await _triage_outputs(db, [a]))


@router.get("/{alert_id}/context")
async def alert_context(
    alert_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("alerts.read"))
) -> dict[str, Any]:
    """Investigation rail: triage/investigation results and related alerts (real data only)."""
    a = await db.get(Alert, alert_id)
    if a is None:
        raise NotFound("Alert not found.")
    steps: dict[str, dict[str, Any]] = {}
    if a.orchestration_run_id:
        for key, out in (
            await db.execute(
                select(OrchestrationStep.agent_key, OrchestrationStep.output).where(
                    OrchestrationStep.run_id == a.orchestration_run_id,
                    OrchestrationStep.status == "succeeded",
                    OrchestrationStep.agent_key.in_(["triage_analyst", "investigation_analyst"]),
                )
            )
        ).all():
            steps[key] = out or {}
    t, inv = steps.get("triage_analyst"), steps.get("investigation_analyst")
    related: list[dict[str, Any]] = []
    ents = [e for e in a.entities if e.get("type") in ("host", "user", "ip")][:8]
    if ents:
        conds = [Alert.entities.contains([{"type": e["type"], "value": e["value"]}]) for e in ents]
        for r in (
            await db.scalars(
                select(Alert)
                .where(
                    or_(*conds),
                    Alert.id != a.id,
                    Alert.event_time.between(
                        a.event_time - timedelta(hours=24), a.event_time + timedelta(hours=24)
                    ),
                )
                .order_by(Alert.event_time.desc())
                .limit(10)
            )
        ).all():
            shared = [e for e in r.entities if e in ents]
            related.append(
                {
                    "id": r.id,
                    "title": r.title,
                    "severity": r.severity,
                    "status": r.status,
                    "event_time": r.event_time,
                    "shared_entities": shared,
                }
            )
    ti = None
    reputation = None
    virustotal = None
    if "threat_intel.read" in auth.permissions:
        from vexora.threat_intelligence.threat_intel.service import matches_for

        ents_all = [*a.entities, *([{"type": "host", "value": a.asset}] if a.asset else [])]
        ti = [
            {
                **m,
                "entity_values": [
                    e["value"]
                    for e in ents_all
                    if e["value"].lower().rstrip(".") == m["indicator"]["value"].lower()
                ],
            }
            for m in await matches_for(db, ents_all)
        ]
        from vexora.threat_intelligence.threat_intel.service import reputation_for

        reputation = await reputation_for(db, [e["value"] for e in ents_all if e["type"] == "ip"])
        from vexora.threat_intelligence.threat_intel.service import virustotal_for

        virustotal = await virustotal_for(db, ents_all)
    from vexora.threat_intelligence.detection.models import DetectionHit

    hits = (
        await db.scalars(
            select(DetectionHit)
            .where(DetectionHit.alert_id == a.id)
            .order_by(DetectionHit.created_at)
        )
    ).all()
    sig = (a.raw or {}).get("_vexora_sigma") or {}
    return {
        "detections": [
            {
                "rule_kind": h.rule_kind,
                "rule_id": h.rule_id,
                "title": h.rule_title,
                "author": h.rule_author,
                "level": h.rule_level,
                "created_alert": h.created_alert,
                "url": sig.get("url") if h.created_alert else None,
                "guidance": (
                    ((a.raw or {}).get("_vexora_analytic") or {}).get("guidance")
                    if h.rule_kind == "analytic"
                    else None
                ),
                "details": (
                    {
                        k: v
                        for k, v in ((a.raw or {}).get("_vexora_analytic") or {}).items()
                        if k not in ("guidance", "title", "author", "key")
                    }
                    if h.rule_kind == "analytic"
                    else None
                ),
                "at": h.created_at,
            }
            for h in hits
        ],
        "threat_intel": ti,
        "ip_reputation": reputation,
        "virustotal": virustotal,
        "entities": a.entities,
        "triage": None
        if t is None
        else {
            **(_triage_summary(t) or {}),
            "recommended_next_steps": t.get("recommended_next_steps") or [],
            "missing_evidence": t.get("missing_evidence") or [],
            "limitations": t.get("limitations") or [],
            "false_positive_considerations": (t.get("ai_assessment") or {}).get(
                "false_positive_considerations"
            )
            or [],
        },
        "investigation": None
        if inv is None
        else {
            "assessment": inv.get("assessment"),
            "summary": inv.get("summary"),
            "ai_used": bool(inv.get("ai_used")),
            "recommended_next_steps": inv.get("recommended_next_steps") or [],
        },
        "related": related,
    }


@router.get("/{alert_id}", response_model=AlertDetailOut)
async def get_alert(
    alert_id: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("alerts.read"))
) -> AlertDetailOut:
    a = await db.get(Alert, alert_id)
    if a is None:
        raise NotFound("Alert not found.")
    names, statuses = await _lookups(db, [a])
    return _out(a, names, statuses, detail=True, triage=await _triage_outputs(db, [a]))
