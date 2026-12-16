"""Response actions, approvals and playbooks API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import Conflict, NotFound
from vexora.api.pagination import Page, PageParams, page_params
from vexora.automation.response import playbooks as pb
from vexora.automation.response import service
from vexora.automation.response.capabilities import CAPABILITIES, validate_target
from vexora.automation.response.models import Playbook, PlaybookRun, ResponseAction
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_any_permission, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert

router = APIRouter(tags=["response"])
DB = Annotated[AsyncSession, Depends(get_db)]
ANY_RESPONSE = require_any_permission("response.request", "response.approve", "response.execute")


def _out(a: ResponseAction, auth: AuthContext | None = None) -> dict[str, Any]:
    cap = CAPABILITIES.get(a.capability)
    me = auth.actor.user_id if auth else None
    perms = auth.permissions if auth else frozenset()
    own = a.requested_by_id is not None and a.requested_by_id == me
    return {
        "id": a.id,
        "capability": a.capability,
        "capability_label": cap.label if cap else a.capability,
        "disruptive": bool(cap and cap.disruptive),
        "connector_id": a.connector_id,
        "connector_name": a.connector_name,
        "vendor": a.vendor,
        "target_type": a.target_type,
        "target": a.target,
        "params": a.params,
        "plan": a.plan,
        "plan_sha256": a.plan_sha256,
        "status": a.status,
        "reason": a.reason,
        "alert_id": a.alert_id,
        "playbook_run_id": a.playbook_run_id,
        "requested_by": a.requested_by_label,
        "requested_by_me": own,
        "reviewed_by": a.reviewed_by_label,
        "reviewed_at": a.reviewed_at,
        "review_note": a.review_note,
        "executed_by": a.executed_by_label,
        "executed_at": a.executed_at,
        "finished_at": a.finished_at,
        "result": a.result,
        "error": a.error,
        "reverses_id": a.reverses_id,
        "reversed_by_id": a.reversed_by_id,
        "expires_at": a.expires_at,
        "created_at": a.created_at,
        "can": {
            "approve": a.status == "requested"
            and "response.approve" in perms
            and (not own or "response.approve_own" in perms),
            "self_approval": own and "response.approve_own" in perms,
            "reject": a.status == "requested" and "response.approve" in perms and not own,
            "execute": a.status == "approved" and "response.execute" in perms,
            "cancel": a.status in ("requested", "approved")
            and (own or "response.approve" in perms),
            "reverse": a.status == "succeeded"
            and not a.reversed_by_id
            and bool(cap and cap.reverse)
            and a.plan.get("reversible", True)
            and "response.request" in perms,
        },
    }


# --------------------------------------------------------------------------- capabilities


@router.get("/response/capabilities")
async def capabilities(db: DB, _: AuthContext = Depends(ANY_RESPONSE)) -> list[dict[str, Any]]:
    rows = (
        await db.scalars(
            select(Connector)
            .where(Connector.kind.in_(service.ACTION_KINDS))
            .order_by(Connector.name)
        )
    ).all()
    return [
        {
            "key": c.key,
            "label": c.label,
            "description": c.description,
            "target_type": c.target_type,
            "disruptive": c.disruptive,
            "reverse": c.reverse,
            "params": c.params,
            "connectors": [
                {"id": x.id, "name": x.name, "vendor": x.vendor, "usable": service.usable(x)}
                for x in rows
                if c.key in service.capabilities_of(x)
            ],
        }
        for c in CAPABILITIES.values()
    ]


# --------------------------------------------------------------------------- actions


class ActionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capability: str = Field(max_length=48)
    connector_id: uuid.UUID
    target: str = Field(min_length=1, max_length=512)
    params: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=5, max_length=2000)
    alert_id: uuid.UUID | None = None


@router.post("/response/actions/preview")
async def preview(
    body: ActionIn, db: DB, _: AuthContext = Depends(require_permission("response.request"))
) -> dict[str, Any]:
    """The exact requests an action would send (read-only lookups only; nothing is changed)."""
    cap = CAPABILITIES.get(body.capability)
    c = await db.get(Connector, body.connector_id)
    if cap is None or c is None or body.capability not in service.capabilities_of(c):
        raise NotFound("Unknown capability or connector")
    target, params = validate_target(cap, body.target, body.params)
    plan = await service._plan(c, cap, target, params, service.isvc.build_adapter)
    return {
        "target": target,
        "params": params,
        "plan": plan.as_dict(),
        "plan_sha256": service.bound_digest(plan, c),
    }


@router.post("/response/actions", status_code=201)
async def create_action(
    body: ActionIn, db: DB, auth: AuthContext = Depends(require_permission("response.request"))
) -> dict[str, Any]:
    if body.alert_id and await db.get(Alert, body.alert_id) is None:
        raise NotFound("Alert not found")
    a = await service.request(
        db,
        auth.actor,
        capability=body.capability,
        connector_id=body.connector_id,
        target=body.target,
        params=body.params,
        reason=body.reason,
        alert_id=body.alert_id,
    )
    return _out(a, auth)


@router.get("/response/actions")
async def list_actions(
    db: DB,
    auth: AuthContext = Depends(ANY_RESPONSE),
    paging: PageParams = Depends(page_params),
    status: Annotated[list[str] | None, Query()] = None,
    alert_id: uuid.UUID | None = None,
    awaiting_me: bool = False,
) -> Page[dict[str, Any]]:
    stmt = select(ResponseAction)
    if status:
        stmt = stmt.where(ResponseAction.status.in_(status))
    if alert_id:
        stmt = stmt.where(ResponseAction.alert_id == alert_id)
    if awaiting_me:
        if "response.approve" in auth.permissions:
            stmt = stmt.where(ResponseAction.status == "requested")
            if "response.approve_own" not in auth.permissions:
                stmt = stmt.where(
                    (ResponseAction.requested_by_id.is_(None))
                    | (ResponseAction.requested_by_id != auth.actor.user_id)
                )
        elif "response.execute" in auth.permissions:
            stmt = stmt.where(ResponseAction.status == "approved")
        else:
            stmt = stmt.where(ResponseAction.id.is_(None))
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = (
        await db.scalars(
            stmt.order_by(ResponseAction.created_at.desc())
            .offset(paging.offset)
            .limit(paging.page_size)
        )
    ).all()
    return Page(
        items=[_out(a, auth) for a in rows],
        total=int(total or 0),
        page=paging.page,
        page_size=paging.page_size,
    )


@router.get("/response/summary")
async def summary(db: DB, auth: AuthContext = Depends(ANY_RESPONSE)) -> dict[str, int]:
    rows = (
        await db.execute(
            select(ResponseAction.status, func.count()).group_by(ResponseAction.status)
        )
    ).all()
    return {str(s): int(n) for s, n in rows}


async def _get(db: AsyncSession, aid: uuid.UUID) -> ResponseAction:
    a = await db.get(ResponseAction, aid)
    if a is None:
        raise NotFound("Response action not found")
    return a


@router.get("/response/actions/{aid}")
async def get_action(
    aid: uuid.UUID, db: DB, auth: AuthContext = Depends(ANY_RESPONSE)
) -> dict[str, Any]:
    return _out(await _get(db, aid), auth)


@router.get("/response/actions/{aid}/forensics")
async def forensic_results(
    aid: uuid.UUID, db: DB, auth: AuthContext = Depends(ANY_RESPONSE)
) -> dict[str, Any]:
    """Progress and rows of the collections a forensic action started (read only)."""
    from vexora.integrations.connectors import service as isvc
    from vexora.integrations.connectors.base import ConnectorError

    a = await _get(db, aid)
    if not a.capability.startswith("forensics.") or a.status != "succeeded":
        raise Conflict("Only succeeded forensic actions have collection results.")
    c = await db.get(Connector, a.connector_id) if a.connector_id else None
    if c is None:
        raise Conflict("The forensic connector no longer exists.")
    adapter = isvc.build_adapter(c)
    out = []
    try:
        for col in (a.result or {}).get("collections", []):
            res = await adapter.results(col["client_id"], col["flow_id"], col["artifacts"])
            out.append({**col, **res})
    except ConnectorError as exc:
        raise Conflict(f"Could not read the results: {exc}") from exc
    finally:
        await adapter.aclose()
    return {"action_id": str(a.id), "collections": out}


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern="^(approve|reject)$")
    note: str | None = Field(default=None, max_length=2000)
    plan_sha256: str = Field(min_length=64, max_length=64)  # what the reviewer actually saw


@router.post("/response/actions/{aid}/review")
async def review(
    aid: uuid.UUID,
    body: ReviewIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("response.approve")),
) -> dict[str, Any]:
    a = await _get(db, aid)
    if body.plan_sha256 != a.plan_sha256:
        raise Conflict(
            "The request changed while you were reviewing it; reload it.", code="plan_mismatch"
        )
    return _out(
        await service.review(db, auth.actor, a, body.decision, body.note, auth.permissions), auth
    )


@router.post("/response/actions/{aid}/execute")
async def execute(
    aid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("response.execute"))
) -> dict[str, Any]:
    return _out(await service.execute(db, auth.actor, aid, auth.permissions), auth)


@router.post("/response/actions/{aid}/cancel")
async def cancel(
    aid: uuid.UUID, db: DB, auth: AuthContext = Depends(ANY_RESPONSE)
) -> dict[str, Any]:
    return _out(await service.cancel(db, auth.actor, await _get(db, aid), auth.permissions), auth)


class ReverseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=5, max_length=2000)


@router.post("/response/actions/{aid}/reverse", status_code=201)
async def reverse(
    aid: uuid.UUID,
    body: ReverseIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("response.request")),
) -> dict[str, Any]:
    return _out(await service.reverse(db, auth.actor, await _get(db, aid), body.reason), auth)


# --------------------------------------------------------------------------- playbooks


async def _readiness(db: AsyncSession, d: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for s in d["steps"]:
        if s["kind"] != "action":
            continue
        conns = await service.connectors_for(db, s["capability"])
        out.append(
            {
                "step": s["id"],
                "capability": s["capability"],
                "label": CAPABILITIES[s["capability"]].label,
                "connectors": [c.name for c in conns],
            }
        )
    return out


async def _pb_out(db: AsyncSession, p: Playbook) -> dict[str, Any]:
    stats = (
        await db.execute(
            select(func.count(), func.max(PlaybookRun.created_at)).where(
                PlaybookRun.playbook_id == p.id
            )
        )
    ).one()
    return {
        "id": p.id,
        "key": p.key,
        "name": p.name,
        "description": p.description,
        "version": p.version,
        "source": p.source,
        "definition": p.definition,
        "enabled": p.enabled,
        "enabled_at": p.enabled_at,
        "readiness": await _readiness(db, p.definition),
        "runs": int(stats[0] or 0),
        "last_run_at": stats[1],
    }


@router.get("/playbooks")
async def list_playbooks(
    db: DB, _: AuthContext = Depends(require_permission("playbooks.read"))
) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(Playbook).order_by(Playbook.name))).all()
    return [await _pb_out(db, p) for p in rows]


def _run_out(r: PlaybookRun) -> dict[str, Any]:
    return {
        "id": r.id,
        "playbook_id": r.playbook_id,
        "playbook_key": r.playbook_key,
        "playbook_version": r.playbook_version,
        "alert_id": r.alert_id,
        "trigger": r.trigger,
        "started_by": r.started_by_label,
        "status": r.status,
        "steps": r.steps,
        "summary": r.summary,
        "created_at": r.created_at,
        "finished_at": r.finished_at,
    }


@router.get("/playbooks/runs")
async def list_runs(
    db: DB,
    _: AuthContext = Depends(require_permission("playbooks.read")),
    alert_id: uuid.UUID | None = None,
    playbook_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    stmt = select(PlaybookRun)
    if alert_id:
        stmt = stmt.where(PlaybookRun.alert_id == alert_id)
    if playbook_id:
        stmt = stmt.where(PlaybookRun.playbook_id == playbook_id)
    rows = (await db.scalars(stmt.order_by(PlaybookRun.created_at.desc()).limit(50))).all()
    return [_run_out(r) for r in rows]


async def _pb(db: AsyncSession, pid: uuid.UUID) -> Playbook:
    p = await db.get(Playbook, pid)
    if p is None:
        raise NotFound("Playbook not found")
    return p


@router.get("/playbooks/{pid}")
async def get_playbook(
    pid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("playbooks.read"))
) -> dict[str, Any]:
    return await _pb_out(db, await _pb(db, pid))


class EnabledIn(BaseModel):
    enabled: bool


@router.put("/playbooks/{pid}/enabled")
async def set_enabled(
    pid: uuid.UUID,
    body: EnabledIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("playbooks.manage")),
) -> dict[str, Any]:
    p = await _pb(db, pid)
    if p.enabled != body.enabled:
        p.enabled = body.enabled
        p.enabled_by_id, p.enabled_at = (
            (auth.actor.user_id, utcnow()) if body.enabled else (None, None)
        )
        p.auto_cursor = None
        audit.record(
            db,
            category="response",
            action="playbook.enable" if body.enabled else "playbook.disable",
            actor=auth.actor,
            resource_type="playbook",
            resource_id=p.id,
            details={"playbook": p.key, "version": p.version},
        )
        await db.commit()
    return await _pb_out(db, p)


class RunIn(BaseModel):
    alert_id: uuid.UUID


@router.post("/playbooks/{pid}/run", status_code=201)
async def run_playbook(
    pid: uuid.UUID,
    body: RunIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("playbooks.read", "response.request")),
) -> dict[str, Any]:
    """Run a playbook on one alert now (enabled or not). Proposed actions await approval."""
    p = await _pb(db, pid)
    alert = await db.get(Alert, body.alert_id)
    if alert is None:
        raise NotFound("Alert not found")
    return _run_out(await pb.run(db, p, alert, auth.actor, "manual"))


@router.get("/playbooks/for-alert/{alert_id}")
async def for_alert(
    alert_id: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("playbooks.read"))
) -> list[dict[str, Any]]:
    """Playbooks whose trigger matches this alert."""
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise NotFound("Alert not found")
    out = []
    for p in (await db.scalars(select(Playbook).order_by(Playbook.name))).all():
        if await pb.matches(db, p.definition, alert):
            out.append({"id": p.id, "key": p.key, "name": p.name, "enabled": p.enabled})
    return out


_ = datetime
