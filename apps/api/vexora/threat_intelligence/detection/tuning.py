"""Noise tuning: VEXORA noise analytics over VEXORA's own alerts.

Each enabled noise analytic (``analytics.NOISE_PACK``) looks for a noise pattern in the
alerts table and records a ``TuningSuggestion``. Nothing is closed or suppressed here: an
analyst applies a suggestion (which creates an ordinary triage pattern, expiring after
``PATTERN_DAYS``) or dismisses it. Applied and dismissed suggestions are never reopened.

Alerts already closed by a false-positive pattern are left out of every count, so a pattern
created from a suggestion does not keep feeding the same suggestion.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.soc_operations.alerts.models import CLOSED, Alert
from vexora.threat_intelligence.detection import analytics
from vexora.threat_intelligence.detection.models import AnalyticRule, TuningSuggestion

log = logging.getLogger(__name__)
PATTERN_DAYS = 30
MAX_PER_CHECK = 50
NOT_PATTERN = func.coalesce(Alert.triage_method, "") != "fp_pattern"


def _where(rule_id: str) -> str:
    """Where a rule is tuned, from its alert rule id."""
    if rule_id.startswith("vexora:"):
        return "analytic"
    if rule_id.startswith("sigma:"):
        return "sigma"
    return "siem"


def _pattern_proposal(rule_id: str, asset: str | None, title: str, why: str) -> dict[str, Any]:
    criteria = {"rule_id": rule_id, **({"asset": asset} if asset else {})}
    return {
        "verdict": "false_positive",
        "criteria": criteria,
        "name": f"Tuning: {title}"[:120],
        "note": why[:2000],
        "expires_in_days": PATTERN_DAYS,
    }


async def _alert_flood(db: AsyncSession, p: dict[str, Any], now: Any) -> list[dict[str, Any]]:
    since = now - timedelta(hours=int(p["window_hours"]))
    n = func.count()
    rows = (
        await db.execute(
            select(Alert.rule_id, Alert.asset, n, func.max(Alert.title), func.max(Alert.severity))
            .where(Alert.ingested_at >= since, Alert.rule_id.is_not(None), NOT_PATTERN)
            .group_by(Alert.rule_id, Alert.asset)
            .having(n >= int(p["min_alerts"]))
            .order_by(n.desc())
            .limit(MAX_PER_CHECK)
        )
    ).all()
    out = []
    for rule_id, asset, count, title, _sev in rows:
        why = (
            f"{count} alerts of rule {rule_id} on {asset or 'no asset'} in the last "
            f"{p['window_hours']} h"
        )
        out.append(
            {
                "rule_id": rule_id,
                "asset": asset,
                "title": f"{title} ({count} alerts in {p['window_hours']} h)",
                "action": "pattern",
                "detail": {"alerts": count, "window_hours": p["window_hours"], "sample": title},
                "proposal": _pattern_proposal(rule_id, asset, title, why),
                "where": _where(rule_id),
            }
        )
    return out


async def _repeated_fp(db: AsyncSession, p: dict[str, Any], now: Any) -> list[dict[str, Any]]:
    since = now - timedelta(days=int(p["days"]))
    fp = func.count().filter(Alert.status == "false_positive")
    closed = func.count().filter(Alert.status.in_(CLOSED))
    rows = (
        await db.execute(
            select(Alert.rule_id, Alert.asset, fp, closed, func.max(Alert.title))
            .where(
                Alert.ingested_at >= since,
                Alert.rule_id.is_not(None),
                NOT_PATTERN,
                Alert.severity != "critical",
            )
            .group_by(Alert.rule_id, Alert.asset)
            .having(
                and_(
                    fp >= int(p["min_closed"]),
                    fp >= float(p["fp_ratio"]) * closed,
                )
            )
            .order_by(fp.desc())
            .limit(MAX_PER_CHECK)
        )
    ).all()
    out = []
    for rule_id, asset, n_fp, n_closed, title in rows:
        why = (
            f"{n_fp} of {n_closed} closed alerts of rule {rule_id} on {asset or 'no asset'} were "
            f"false positives in the last {p['days']} days"
        )
        out.append(
            {
                "rule_id": rule_id,
                "asset": asset,
                "title": f"{title} (false positive {n_fp} of {n_closed} times)",
                "action": "pattern",
                "detail": {"false_positives": n_fp, "closed": n_closed, "days": p["days"]},
                "proposal": _pattern_proposal(rule_id, asset, title, why),
                "where": _where(rule_id),
            }
        )
    return out


async def _noisy_rule(db: AsyncSession, p: dict[str, Any], now: Any) -> list[dict[str, Any]]:
    since = now - timedelta(hours=int(p["window_hours"]))
    total = func.count()
    low = func.sum(
        case(
            (
                or_(
                    Alert.triage_method.in_(("below_threshold", "fp_pattern")),
                    Alert.status == "false_positive",
                ),
                1,
            ),
            else_=0,
        )
    )
    tp = func.count().filter(Alert.triage_method == "tp_pattern")
    rows = (
        await db.execute(
            select(Alert.rule_id, total, low, func.max(Alert.title))
            .where(Alert.ingested_at >= since, Alert.rule_id.is_not(None))
            .group_by(Alert.rule_id)
            .having(
                and_(
                    total >= int(p["min_alerts"]),
                    low >= float(p["fp_ratio"]) * total,
                    tp == 0,
                )
            )
            .order_by(total.desc())
            .limit(MAX_PER_CHECK)
        )
    ).all()
    out = []
    for rule_id, n, n_low, title in rows:
        where = _where(rule_id)
        hint = {
            "analytic": "Raise the analytic's threshold or add an exclusion on it.",
            "sigma": "Disable the Sigma rule, or copy it and narrow its conditions.",
            "siem": "Lower the rule's level or add an exception in the SIEM.",
        }[where]
        out.append(
            {
                "rule_id": rule_id,
                "asset": None,
                "title": f"{title} ({n} alerts in {p['window_hours']} h, {n_low} of low value)",
                "action": "review",
                "detail": {
                    "alerts": n,
                    "low_value": int(n_low or 0),
                    "window_hours": p["window_hours"],
                    "hint": hint,
                },
                "proposal": {"hint": hint},
                "where": where,
            }
        )
    return out


CHECKS = {"alert_flood": _alert_flood, "repeated_fp": _repeated_fp, "noisy_rule": _noisy_rule}


async def scan(db: AsyncSession) -> dict[str, int]:
    """Run every enabled noise analytic; upsert open suggestions. Returns found per analytic."""
    now = utcnow()
    rules = (
        await db.scalars(
            select(AnalyticRule).where(AnalyticRule.kind == "noise", AnalyticRule.enabled.is_(True))
        )
    ).all()
    found: dict[str, int] = {}
    for rule in rules:
        check = CHECKS.get(rule.definition.get("check", ""))
        if check is None:
            continue
        items = await check(db, analytics.effective(rule), now)
        found[rule.key] = len(items)
        for it in items:
            key = f"{rule.key}|{it['rule_id']}|{it['asset'] or ''}"[:600]
            values = {
                "id": uuid.uuid4(),
                "analytic_id": rule.id,
                "key": key,
                "title": it["title"][:500],
                "rule_id": (it["rule_id"] or "")[:64] or None,
                "asset": (it["asset"] or "")[:255] or None,
                "action": it["action"],
                "detail": {**it["detail"], "where": it["where"]},
                "proposal": it["proposal"],
                "status": "open",
                "first_seen": now,
                "last_seen": now,
            }
            stmt = insert(TuningSuggestion).values(values)
            # refresh the numbers; never reopen an applied or dismissed suggestion
            await db.execute(
                stmt.on_conflict_do_update(
                    constraint="uq_tuning_suggestions_key",
                    set_={
                        "title": stmt.excluded.title,
                        "detail": stmt.excluded.detail,
                        "proposal": case(
                            (TuningSuggestion.status == "open", stmt.excluded.proposal),
                            else_=TuningSuggestion.proposal,
                        ),
                        "last_seen": now,
                    },
                )
            )
    await db.commit()
    if any(found.values()):
        log.info("noise tuning scan", extra={"found": found})
    return found
