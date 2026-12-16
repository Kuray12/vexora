"""Service-level targets for incidents and cases.

Flow
----
1. An administrator turns SLA tracking on (Settings → SLA) and sets the targets: per incident
   priority, minutes to *acknowledge*, *contain* and *close*; per case severity, minutes to a
   *verdict*. ``enabled_since`` is recorded at that moment.
2. Every incident or case created from then on gets its due times, counted from its creation
   (the moment the SOC became accountable for it, not the earliest evidence, which can be
   days older). Older items get no SLA, so switching it on never floods the queue with
   breaches. Incidents are stamped when created and re-stamped when the priority changes;
   cases are stamped by the worker within a minute (they are opened from several places).
3. A target is *met* when the stage is reached in time (``acknowledged_at``,
   ``contained_at``, ``closed_at``, ``concluded_at``), *late* when reached after the due time,
   *breached* while still open past the due time, *at risk* when less than ``at_risk_percent``
   of the allowed time is left, otherwise *on track*.
4. The worker checks open items every minute and sends one notification per target when it
   becomes at risk and one when it is breached (event ``sla_breach``), through the channels
   configured under Notifications.

The due times are stored, so changing the targets later does not rewrite the history of
incidents that were already measured.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow

log = logging.getLogger("vexora.sla")

INCIDENT_TARGETS: dict[str, tuple[str, str, str]] = {
    # target: (due column, reached column, label)
    "acknowledge": ("sla_ack_due_at", "acknowledged_at", "Acknowledge"),
    "contain": ("sla_contain_due_at", "contained_at", "Contain"),
    "close": ("sla_close_due_at", "closed_at", "Close"),
}
CASE_TARGET = ("sla_due_at", "concluded_at", "Verdict")
PRIORITY_SEVERITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}
STATE_RANK = {"met": 0, "on_track": 1, "late": 2, "at_risk": 3, "breached": 4}


# --------------------------------------------------------------------------- evaluation


def evaluate(
    start: datetime, due: datetime | None, reached: datetime | None, now: datetime, at_risk: int
) -> dict[str, Any] | None:
    """State of one target. ``None`` when the item has no SLA."""
    if due is None:
        return None
    allowed = max(1.0, (due - start).total_seconds())
    if reached is not None:
        state = "met" if reached <= due else "late"
        return {
            "state": state,
            "due_at": due.isoformat(),
            "reached_at": reached.isoformat(),
            "seconds_left": None,
            "overdue_seconds": max(0, int((reached - due).total_seconds())),
        }
    left = (due - now).total_seconds()
    if left < 0:
        state = "breached"
    elif left <= allowed * at_risk / 100:
        state = "at_risk"
    else:
        state = "on_track"
    return {
        "state": state,
        "due_at": due.isoformat(),
        "reached_at": None,
        "seconds_left": int(left) if left >= 0 else 0,
        "overdue_seconds": int(-left) if left < 0 else 0,
    }


def incident_sla(inc: Any, now: datetime, at_risk: int) -> dict[str, Any] | None:
    targets = {}
    for key, (due_col, done_col, label) in INCIDENT_TARGETS.items():
        st = evaluate(inc.created_at, getattr(inc, due_col), getattr(inc, done_col), now, at_risk)
        if st is not None:
            targets[key] = {**st, "label": label}
    if not targets:
        return None
    return {"targets": targets, **_summary(targets)}


def case_sla(inv: Any, now: datetime, at_risk: int) -> dict[str, Any] | None:
    due_col, done_col, label = CASE_TARGET
    st = evaluate(inv.created_at, getattr(inv, due_col), getattr(inv, done_col), now, at_risk)
    if st is None:
        return None
    targets = {"verdict": {**st, "label": label}}
    return {"targets": targets, **_summary(targets)}


def _summary(targets: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Worst state, and the next open target (what the analyst must do next)."""
    worst = max(targets.values(), key=lambda t: STATE_RANK[t["state"]])["state"]
    open_ = [(k, t) for k, t in targets.items() if t["reached_at"] is None]
    nxt = min(open_, key=lambda kv: kv[1]["due_at"]) if open_ else None
    return {
        "state": worst,
        "next": {"target": nxt[0], **nxt[1]} if nxt else None,
    }


# --------------------------------------------------------------------------- assignment


async def _policy(db: AsyncSession) -> Any:
    from vexora.core.settings import service as settings

    return (await settings.load(db)).sla


def _since(p: Any) -> datetime | None:
    return datetime.fromisoformat(p.enabled_since) if p.enabled and p.enabled_since else None


def stamp_incident(inc: Any, p: Any) -> bool:
    """Set the incident's due times from its priority. Returns whether it is SLA-tracked."""
    since = _since(p)
    created = inc.created_at or utcnow()
    if since is None or created < since:
        return False
    t = p.incident[inc.priority]
    inc.sla_ack_due_at = created + timedelta(minutes=t.acknowledge_minutes)
    inc.sla_contain_due_at = created + timedelta(minutes=t.contain_minutes)
    inc.sla_close_due_at = created + timedelta(minutes=t.close_minutes)
    return True


async def on_incident_created(db: AsyncSession, inc: Any) -> None:
    stamp_incident(inc, await _policy(db))


async def on_priority_changed(db: AsyncSession, inc: Any) -> None:
    """Re-stamp a tracked incident; notifications already sent for the old targets stay."""
    if inc.sla_ack_due_at is None:
        return
    p = await _policy(db)
    if p.enabled:
        stamp_incident(inc, p)
        inc.sla_notified = []


async def stamp_pending(db: AsyncSession, p: Any) -> int:
    """Give due times to incidents and cases created since SLA tracking was switched on."""
    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.investigations.models import Investigation

    since = _since(p)
    if since is None:
        return 0
    n = 0
    for inc in (
        await db.scalars(
            select(Incident)
            .where(Incident.sla_ack_due_at.is_(None), Incident.created_at >= since)
            .limit(500)
        )
    ).all():
        n += stamp_incident(inc, p)
    for inv in (
        await db.scalars(
            select(Investigation)
            .where(Investigation.sla_due_at.is_(None), Investigation.created_at >= since)
            .limit(500)
        )
    ).all():
        minutes = getattr(p.case, inv.severity, None) or p.case.medium
        inv.sla_due_at = inv.created_at + timedelta(minutes=minutes)
        n += 1
    return n


# --------------------------------------------------------------------------- monitoring


async def tick(db: AsyncSession) -> dict[str, int]:
    """Stamp new items and notify targets that became at risk or breached (once each)."""
    from vexora.integrations.notify import service as notify
    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.incidents.service import ref as inc_ref
    from vexora.soc_operations.investigations.models import Investigation
    from vexora.soc_operations.investigations.service import ref as inv_ref

    p = await _policy(db)
    if not p.enabled:
        return {"stamped": 0, "notified": 0}
    stamped = await stamp_pending(db, p)
    now = utcnow()
    sent = 0

    async def alert(
        row: Any,
        kind: str,
        key: str,
        label: str,
        st: dict[str, Any],
        title: str,
        sev: str,
        path: str,
    ) -> None:
        nonlocal sent
        mark = f"{key}:{st['state']}"
        done = list(row.sla_notified or [])
        if mark in done:
            return
        if st["state"] == "breached":
            when = f"breached {_dur(st['overdue_seconds'])} ago"
        else:
            when = f"due in {_dur(st['seconds_left'])}"
        await notify.safe(
            notify.emit(
                db,
                "sla_breach",
                title=f"SLA {'breached' if st['state'] == 'breached' else 'at risk'}: {title}",
                severity=sev,
                path=path,
                facts=[
                    ("Target", f"{label} ({kind})"),
                    ("Status", when),
                    ("Due", datetime.fromisoformat(st["due_at"]).strftime("%Y-%m-%d %H:%M UTC")),
                ],
            )
        )
        row.sla_notified = [*done, mark]
        sent += 1

    incs = (
        await db.scalars(
            select(Incident).where(
                Incident.status != "closed", Incident.sla_ack_due_at.is_not(None)
            )
        )
    ).all()
    for inc in incs:
        sla = incident_sla(inc, now, p.at_risk_percent)
        for key, st in (sla or {}).get("targets", {}).items():
            if st["state"] in ("at_risk", "breached"):
                await alert(
                    inc,
                    "incident",
                    key,
                    st["label"],
                    st,
                    f"{inc_ref(inc)} {inc.title}",
                    PRIORITY_SEVERITY.get(inc.priority, "medium"),
                    f"/incidents/{inc.id}",
                )
    invs = (
        await db.scalars(
            select(Investigation).where(
                Investigation.concluded_at.is_(None),
                Investigation.status.in_(("open", "in_progress")),
                Investigation.sla_due_at.is_not(None),
            )
        )
    ).all()
    for inv in invs:
        st = (case_sla(inv, now, p.at_risk_percent) or {}).get("targets", {}).get("verdict")
        if st and st["state"] in ("at_risk", "breached"):
            await alert(
                inv,
                "case",
                "verdict",
                "Verdict",
                st,
                f"{inv_ref(inv)} {inv.title}",
                inv.severity,
                f"/investigations/{inv.id}",
            )
    if stamped or sent:
        await db.commit()
    return {"stamped": stamped, "notified": sent}


def _dur(seconds: int | None) -> str:
    s = int(seconds or 0)
    if s < 3600:
        return f"{max(1, s // 60)} min"
    if s < 86400:
        return f"{s // 3600} h {s % 3600 // 60} min"
    return f"{s // 86400} d {s % 86400 // 3600} h"


# --------------------------------------------------------------------------- queries


def _secs(interval: Any) -> Any:
    return func.extract("epoch", interval)


def incident_state_filter(state: str, now: datetime, at_risk: int) -> Any:
    """SQL condition: the incident has at least one target in ``state`` (breached/at_risk)."""
    from vexora.soc_operations.incidents.models import Incident

    conds = []
    for due_col, done_col, _ in INCIDENT_TARGETS.values():
        due, done = getattr(Incident, due_col), getattr(Incident, done_col)
        if state == "breached":
            conds.append(and_(due.is_not(None), or_(and_(done.is_(None), due < now), done > due)))
        else:
            conds.append(
                and_(
                    due.is_not(None),
                    done.is_(None),
                    due >= now,
                    _secs(due - now) <= _secs(due - Incident.created_at) * (at_risk / 100),
                )
            )
    return or_(*conds)


def case_state_filter(state: str, now: datetime, at_risk: int) -> Any:
    from vexora.soc_operations.investigations.models import Investigation as I

    due, done = I.sla_due_at, I.concluded_at
    if state == "breached":
        return and_(due.is_not(None), or_(and_(done.is_(None), due < now), done > due))
    return and_(
        due.is_not(None),
        done.is_(None),
        due >= now,
        _secs(due - now) <= _secs(due - I.created_at) * (at_risk / 100),
    )


async def incident_compliance(db: AsyncSession, days: int = 30) -> dict[str, Any]:
    """Share of measured targets met, over incidents created in the last ``days``.

    A target counts once it is decided: reached (met or late) or past due while open
    (breached). Targets still running are not counted yet.
    """
    from vexora.soc_operations.incidents.models import Incident

    now = utcnow()
    since = now - timedelta(days=days)
    out: dict[str, Any] = {"days": days, "targets": {}}
    met_all = total_all = 0
    for key, (due_col, done_col, label) in INCIDENT_TARGETS.items():
        due, done = getattr(Incident, due_col), getattr(Incident, done_col)
        base = (
            select(func.count())
            .select_from(Incident)
            .where(Incident.created_at >= since, due.is_not(None))
        )
        met = int(await db.scalar(base.where(done.is_not(None), done <= due)) or 0)
        missed = int(
            await db.scalar(base.where(or_(done > due, and_(done.is_(None), due < now)))) or 0
        )
        total = met + missed
        out["targets"][key] = {
            "label": label,
            "met": met,
            "missed": missed,
            "percent": round(met * 100 / total) if total else None,
        }
        met_all, total_all = met_all + met, total_all + total
    out["percent"] = round(met_all * 100 / total_all) if total_all else None
    out["measured"] = total_all
    return out
