"""Response actions: request → four-eyes approval bound to the exact payload → execution."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from vexora.automation.response import adapters as ad
from vexora.automation.response.capabilities import (
    CAPABILITIES,
    Capability,
    in_networks,
    validate_target,
)
from vexora.automation.response.models import ResponseAction
from vexora.core.audit import service as audit
from vexora.db.base import utcnow
from vexora.integrations.connectors import service as isvc
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector

log = logging.getLogger(__name__)
ACTION_KINDS = ("edr", "network", "identity", "forensics")
Builder = Callable[[Connector], Any]


def capabilities_of(c: Connector) -> tuple[str, ...]:
    if c.kind not in ACTION_KINDS:
        return ()
    spec = vendors.BY_KEY.get((c.vendor, c.product))
    if spec is None or (c.config or {}).get("response_mode") == "none":
        return ()
    return spec.capabilities


def usable(c: Connector) -> bool:
    return c.enabled and bool((c.last_test_result or {}).get("ok"))


async def connectors_for(db: AsyncSession, capability: str) -> list[Connector]:
    rows = (
        await db.scalars(
            select(Connector).where(Connector.kind.in_(ACTION_KINDS)).order_by(Connector.name)
        )
    ).all()
    return [c for c in rows if capability in capabilities_of(c) and usable(c)]


def _cap(key: str) -> Capability:
    cap = CAPABILITIES.get(key)
    if cap is None:
        raise ValidationFailed(f"Unknown response capability '{key}'.")
    return cap


def endpoint_binding(c: Connector) -> dict[str, Any]:
    """What an approval is bound to besides the requests: which connector, its endpoint
    settings (URL, certificate pin, protected ranges...) and the credential version.

    No secret goes in: the settings are stored unencrypted and the credentials are represented
    only by the time they were last replaced.
    """
    cfg = json.dumps(c.config or {}, sort_keys=True, default=str)
    return {
        "connector_id": str(c.id),
        "vendor": c.vendor,
        "product": c.product,
        "url": (c.config or {}).get("url"),
        "config_sha256": hashlib.sha256(cfg.encode()).hexdigest(),
        "credentials_version": c.credentials_updated_at.isoformat()
        if c.credentials_updated_at
        else None,
    }


def bound_digest(plan: ad.Plan, c: Connector) -> str:
    return plan.digest(endpoint_binding(c))


def _protected_hit(c: Connector, capability: str, target: str) -> bool:
    if capability != "network.block_ip":
        return False
    return in_networks(target, (c.config or {}).get("protected_networks"))


def _dedupe(capability: str, connector_id: uuid.UUID, target: str) -> str:
    return hashlib.sha256(f"{capability}|{connector_id}|{target}".encode()).hexdigest()


async def _plan(
    c: Connector, cap: Capability, target: str, params: dict[str, Any], build: Builder
) -> ad.Plan:
    adapter = build(c)
    try:
        return await adapter.plan(cap.key, target, params)  # type: ignore[no-any-return]
    except ConnectorError as exc:
        raise Conflict(f"{c.name}: {exc}", code="plan_failed") from exc
    finally:
        await adapter.aclose()


def _audit(db: AsyncSession, actor: Actor, a: ResponseAction, action: str, **details: Any) -> None:
    audit.record(
        db,
        category="response",
        action=f"response.{action}",
        actor=actor,
        resource_type="response_action",
        resource_id=a.id,
        details={
            "capability": a.capability,
            "connector": a.connector_name,
            "target": a.target,
            "plan_sha256": a.plan_sha256,
            **details,
        },
    )


async def request(
    db: AsyncSession,
    actor: Actor,
    *,
    capability: str,
    connector_id: uuid.UUID,
    target: str,
    params: dict[str, Any] | None,
    reason: str,
    alert_id: uuid.UUID | None = None,
    playbook_run_id: uuid.UUID | None = None,
    reverses: ResponseAction | None = None,
    build: Builder | None = None,
    commit: bool = True,
) -> ResponseAction:
    build = build or isvc.build_adapter
    cap = _cap(capability)
    if len((reason or "").strip()) < 5:
        raise ValidationFailed("Give a reason for the action (at least 5 characters).")
    c = await db.get(Connector, connector_id)
    if c is None or c.kind not in ACTION_KINDS:
        raise NotFound("Connector not found")
    if capability not in capabilities_of(c):
        raise ValidationFailed(f"{c.name} does not support '{cap.label}'.")
    if not usable(c):
        raise Conflict(
            f"{c.name} is disabled or has not passed a connection test.",
            code="connector_unavailable",
        )
    target, clean = validate_target(cap, target, params or {})
    if _protected_hit(c, capability, target):
        raise ValidationFailed(f"{target} is in this connector's 'never block' ranges.")
    plan = await _plan(c, cap, target, clean, build)
    a = ResponseAction(
        id=uuid.uuid4(),
        capability=capability,
        connector_id=c.id,
        connector_name=c.name,
        vendor=c.vendor,
        target_type=cap.target_type,
        target=target,
        params=clean,
        plan=plan.as_dict(),
        plan_sha256=bound_digest(plan, c),
        dedupe_key=_dedupe(capability, c.id, target),
        status="requested",
        reason=reason.strip()[:2000],
        alert_id=alert_id,
        playbook_run_id=playbook_run_id,
        requested_by_id=actor.user_id,
        requested_by_label=actor.label,
        reverses_id=reverses.id if reverses else None,
        created_at=utcnow(),
    )
    open_one = await db.scalar(
        select(ResponseAction.id).where(
            ResponseAction.dedupe_key == a.dedupe_key,
            ResponseAction.status.in_(("requested", "approved", "executing")),
        )
    )
    if open_one:
        raise Conflict(
            "The same action on this target is already open.",
            code="duplicate",
            details={"action_id": str(open_one)},
        )
    db.add(a)
    _audit(db, actor, a, "request", reason=a.reason[:500], summary=plan.summary)
    if commit:
        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            raise Conflict(
                "The same action on this target is already open.", code="duplicate"
            ) from exc
    else:
        await db.flush()
    return a


async def review(
    db: AsyncSession,
    actor: Actor,
    a: ResponseAction,
    decision: str,
    note: str | None,
    permissions: frozenset[str] | set[str],
) -> ResponseAction:
    if decision not in ("approve", "reject"):
        raise ValidationFailed("decision must be approve or reject")
    if "response.approve" not in permissions:
        raise PermissionDenied("Reviewing response actions requires response.approve.")
    a = await _lock(db, a.id)  # a concurrent review or cancel waits, then sees the new status
    if a.status != "requested":
        raise Conflict(f"Cannot {decision} an action in status '{a.status}'.")
    note = (note or "").strip() or None
    self_approval = False
    if a.requested_by_id is not None and a.requested_by_id == actor.user_id:
        if decision == "reject":
            raise PermissionDenied("Cancel your own request instead of rejecting it.")
        if "response.approve_own" not in permissions:
            raise PermissionDenied(
                "Four-eyes rule: an action cannot be approved by the person who requested it."
            )
        if len(note or "") < 10:
            raise ValidationFailed(
                "Approving your own request needs a justification (at least 10 characters)."
            )
        self_approval, note = True, f"[self-approval] {note}"
    if decision == "reject" and not note:
        raise ValidationFailed("A rejection needs a note for the requester.")
    if decision == "approve":
        c = await db.get(Connector, a.connector_id) if a.connector_id else None
        if c is None or not usable(c):
            raise Conflict(
                "The connector is no longer enabled and validated.", code="connector_unavailable"
            )
        if _protected_hit(c, a.capability, a.target):
            raise Conflict(
                f"{a.target} is now in this connector's 'never block' ranges.", code="protected"
            )
    a.status = "approved" if decision == "approve" else "rejected"
    a.reviewed_by_id, a.reviewed_by_label, a.reviewed_at = actor.user_id, actor.label, utcnow()
    a.review_note = note
    _audit(db, actor, a, "self_approve" if self_approval else decision, note=(note or "")[:500])
    await db.commit()
    return a


async def cancel(
    db: AsyncSession, actor: Actor, a: ResponseAction, permissions: frozenset[str] | set[str]
) -> ResponseAction:
    a = await _lock(db, a.id)
    if a.status not in ("requested", "approved"):
        raise Conflict(f"Cannot cancel an action in status '{a.status}'.")
    if a.requested_by_id != actor.user_id and "response.approve" not in permissions:
        raise PermissionDenied("Only the requester or a reviewer can cancel this action.")
    a.status = "cancelled"
    _audit(db, actor, a, "cancel")
    await db.commit()
    return a


async def _lock(db: AsyncSession, action_id: uuid.UUID) -> ResponseAction:
    """Row-lock the action and read its current state (not a stale identity-map copy)."""
    a = await db.scalar(
        select(ResponseAction)
        .where(ResponseAction.id == action_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if a is None:
        raise NotFound("Response action not found")
    return a


async def execute(
    db: AsyncSession,
    actor: Actor,
    action_id: uuid.UUID,
    permissions: frozenset[str] | set[str],
    build: Builder | None = None,
) -> ResponseAction:
    build = build or isvc.build_adapter
    if "response.execute" not in permissions:
        raise PermissionDenied("Executing response actions requires response.execute.")
    a = await _lock(db, action_id)
    if a.status != "approved":
        raise Conflict(
            f"Only approved actions can run (this one is '{a.status}').", code="not_approved"
        )
    a.status, a.executed_by_id, a.executed_by_label, a.executed_at = (
        "executing",
        actor.user_id,
        actor.label,
        utcnow(),
    )
    await db.commit()  # claimed: a second click or worker cannot run it again
    return await _run(db, actor, a, build)


async def _run(db: AsyncSession, actor: Actor, a: ResponseAction, build: Builder) -> ResponseAction:
    cap = CAPABILITIES[a.capability]
    c = await db.get(Connector, a.connector_id) if a.connector_id else None
    try:
        if c is None or not usable(c):
            raise ConnectorError("the connector is no longer enabled and validated")
        if _protected_hit(c, a.capability, a.target):
            raise ConnectorError(
                f"{a.target} is now in this connector's 'never block' ranges; not executed"
            )
        fresh = await _plan(c, cap, a.target, a.params, build)
        if bound_digest(fresh, c) != a.plan_sha256:
            raise ConnectorError(
                "the prepared request changed since approval (the host now resolves to another "
                "device, or the connector's URL, settings or credentials changed); request the "
                "action again"
            )
        adapter = build(c)
        try:
            result = await adapter.execute(fresh)
        finally:
            await adapter.aclose()
        a.status, a.result, a.error = "succeeded", result, None
        minutes = a.params.get("duration_minutes")
        if minutes and cap.reverse and fresh.reversible and not fresh.native_expiry:
            a.expires_at = utcnow() + timedelta(minutes=int(minutes))
        if a.reverses_id:
            orig = await db.get(ResponseAction, a.reverses_id)
            if orig is not None:
                orig.reversed_by_id, orig.expires_at, orig.error = a.id, None, None
    except (ConnectorError, Conflict) as exc:
        a.status, a.error = "failed", str(exc)[:2000]
    except Exception as exc:
        log.exception("response action crashed", extra={"action": str(a.id)})
        a.status, a.error = "failed", f"internal error: {type(exc).__name__}"
    a.finished_at = utcnow()
    _audit(db, actor, a, "execute", outcome=a.status, error=a.error)
    await db.commit()
    return a


async def reverse(
    db: AsyncSession,
    actor: Actor,
    a: ResponseAction,
    reason: str,
    build: Builder | None = None,
) -> ResponseAction:
    build = build or isvc.build_adapter
    cap = CAPABILITIES[a.capability]
    if a.status != "succeeded" or a.reversed_by_id or not cap.reverse:
        raise Conflict("Only a succeeded, not yet reversed, reversible action can be undone.")
    if not a.plan.get("reversible", True):
        raise Conflict("This vendor cannot undo the action through its API; use its console.")
    if a.connector_id is None:
        raise Conflict("The connector was deleted.")
    params = {k: v for k, v in a.params.items() if k != "duration_minutes"}
    return await request(
        db,
        actor,
        capability=cap.reverse,
        connector_id=a.connector_id,
        target=a.target,
        params=params,
        reason=reason,
        alert_id=a.alert_id,
        reverses=a,
        build=build,
    )


# A failed automatic reversal is retried after these delays, then given up (lift by hand).
EXPIRY_RETRY = (timedelta(minutes=15), timedelta(hours=1), timedelta(hours=4), timedelta(hours=12))
EXPIRY_MAX_ATTEMPTS = len(EXPIRY_RETRY) + 1


async def expire_due(db: AsyncSession, build: Builder | None = None) -> int:
    """Lift time-limited blocks whose time is up (the approval covered the duration).

    A failed reversal is retried with growing delays and abandoned after
    EXPIRY_MAX_ATTEMPTS, so an unreachable device does not create an action every cycle.
    """
    build = build or isvc.build_adapter
    due = (
        await db.scalars(
            select(ResponseAction)
            .where(
                ResponseAction.status == "succeeded",
                ResponseAction.expires_at <= utcnow(),
                ResponseAction.reversed_by_id.is_(None),
            )
            .limit(20)
        )
    ).all()
    system = Actor.system("response-expiry")
    n = 0
    for a in due:
        try:
            r = await reverse(
                db,
                system,
                a,
                f"Automatic end of the {a.params.get('duration_minutes')}"
                " minute duration approved with the original action",
                build=build,
            )
        except (Conflict, ValidationFailed, NotFound) as exc:
            a.expires_at = None  # do not retry forever; visible on the action
            a.error = f"automatic reversal not possible: {exc}"[:2000]
            await db.commit()
            continue
        r.status, r.reviewed_by_label, r.reviewed_at = (
            "approved",
            "auto (duration approved)",
            utcnow(),
        )
        r.review_note = f"Pre-approved by the approval of action {a.id}"
        r.executed_by_label, r.executed_at = system.label, utcnow()
        r.status = "executing"
        await db.commit()
        r = await _run(db, system, r, build)
        n += 1
        if r.status != "succeeded":
            await _schedule_expiry_retry(db, a, r)
    return n


async def _schedule_expiry_retry(db: AsyncSession, a: ResponseAction, last: ResponseAction) -> None:
    failed = await db.scalar(
        select(func.count())
        .select_from(ResponseAction)
        .where(ResponseAction.reverses_id == a.id, ResponseAction.status == "failed")
    )
    attempts = int(failed or 0)
    if attempts >= EXPIRY_MAX_ATTEMPTS:
        a.expires_at = None  # stop: visible on the action, an analyst lifts it by hand
        a.error = (
            f"automatic reversal failed {attempts} times, last: {last.error}; "
            "lift the block manually (Undo) once the device is reachable"
        )[:2000]
    else:
        a.expires_at = utcnow() + EXPIRY_RETRY[attempts - 1]
        a.error = f"automatic reversal attempt {attempts} failed: {last.error}"[:2000]
    await db.commit()
