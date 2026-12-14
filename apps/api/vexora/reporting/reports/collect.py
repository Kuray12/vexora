"""Report data collectors. Every number comes from a database query over the period."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.orchestration import agents as agent_mod
from vexora.ai_intelligence.orchestration.models import (
    OrchestrationRun,
    OrchestrationStep,
    ScheduledOperation,
    ScheduledOperationExecution,
)
from vexora.core.audit.models import AuditLog
from vexora.core.identity.models import User
from vexora.core.rbac.models import Role, RolePermission, UserRole
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES
from vexora.reporting.reports.definitions import action_label
from vexora.reporting.reports.document import (
    Bars,
    Callout,
    CoverageItem,
    Kpi,
    KpiRow,
    Section,
    StackedSeries,
    Table,
)

AUDIT_ROW_LIMIT = 2000
ADMIN_ROW_LIMIT = 300


@dataclass
class Period:
    start: datetime  # UTC, inclusive
    end: datetime  # UTC, exclusive
    tz: ZoneInfo

    @property
    def days(self) -> int:
        return max(1, round((self.end - self.start).total_seconds() / 86400))

    @property
    def bucket(self) -> str:
        return "day" if self.days <= 31 else "week"

    def fmt(self, dt: datetime | None, with_time: bool = True) -> str:
        if dt is None:
            return "—"
        local = dt.astimezone(self.tz)
        return local.strftime("%d %b %Y, %H:%M") if with_time else local.strftime("%d %b %Y")

    def bucket_labels(self) -> list[tuple[datetime, str]]:
        """Naive local bucket starts (matching date_trunc on local time) with labels."""
        start = self.start.astimezone(self.tz).replace(tzinfo=None)
        end = self.end.astimezone(self.tz).replace(tzinfo=None)
        cur = start.replace(hour=0, minute=0, second=0, microsecond=0)
        if self.bucket == "week":
            cur -= timedelta(days=cur.weekday())  # ISO week starts Monday, like date_trunc
        step = timedelta(days=1 if self.bucket == "day" else 7)
        out: list[tuple[datetime, str]] = []
        while cur < end:
            label = cur.strftime("%d %b") if self.bucket == "day" else f"wk {cur.strftime('%d %b')}"
            out.append((cur, label))
            cur += step
        return out


def _in(col: Any, p: Period) -> list[Any]:
    return [col >= p.start, col < p.end]


async def _bucket_counts(
    db: AsyncSession, stmt: Select[Any], col: Any, p: Period
) -> dict[datetime, int]:
    """Count rows of ``stmt`` per local day/week bucket."""
    bucket = func.date_trunc(p.bucket, func.timezone(str(p.tz), col)).label("b")
    sub = stmt.add_columns(bucket).subquery()
    rows = (await db.execute(select(sub.c.b, func.count()).group_by(sub.c.b))).all()
    return {b: n for b, n in rows}


def _pct(n: int, d: int) -> str:
    return f"{round(100 * n / d)}%" if d else "—"


# --------------------------------------------------------------------------- #
# SOC operations
# --------------------------------------------------------------------------- #


async def soc_operations(db: AsyncSession, p: Period) -> dict[str, Any]:
    run_where = _in(OrchestrationRun.created_at, p)

    async def group(col: Any) -> list[tuple[str, int]]:
        rows = (
            await db.execute(
                select(col, func.count())
                .where(*run_where)
                .group_by(col)
                .order_by(func.count().desc())
            )
        ).all()
        return [(str(k), int(n)) for k, n in rows]

    by_status = await group(OrchestrationRun.status)
    by_priority = sorted(await group(OrchestrationRun.priority))
    by_class = await group(OrchestrationRun.event_class)
    by_trigger = await group(OrchestrationRun.trigger_type)
    total = sum(n for _, n in by_status)
    escalated_total = int(
        await db.scalar(
            select(func.count())
            .select_from(OrchestrationRun)
            .where(*run_where, OrchestrationRun.escalated.is_(True))
        )
        or 0
    )
    escalations = (
        await db.scalars(
            select(OrchestrationRun)
            .where(*run_where, OrchestrationRun.escalated.is_(True))
            .order_by(OrchestrationRun.created_at)
            .limit(50)
        )
    ).all()

    step_rows = (
        await db.execute(
            select(
                OrchestrationStep.agent_key,
                OrchestrationStep.status,
                func.count(),
                func.avg(
                    func.extract(
                        "epoch", OrchestrationStep.finished_at - OrchestrationStep.started_at
                    )
                ),
            )
            .join(OrchestrationRun, OrchestrationRun.id == OrchestrationStep.run_id)
            .where(*run_where)
            .group_by(OrchestrationStep.agent_key, OrchestrationStep.status)
        )
    ).all()
    agents: dict[str, dict[str, Any]] = {}
    for key, status, n, avg in step_rows:
        a = agents.setdefault(key, {"by": Counter(), "avg": None})
        a["by"][status] += int(n)
        if status == "succeeded" and avg is not None:
            a["avg"] = float(avg)
    blocked_outputs = (
        await db.scalars(
            select(OrchestrationStep.output)
            .join(OrchestrationRun, OrchestrationRun.id == OrchestrationStep.run_id)
            .where(*run_where, OrchestrationStep.status == "blocked")
        )
    ).all()
    deps = Counter(m for o in blocked_outputs for m in (o or {}).get("missing_dependencies", []))
    disabled_blocks = sum(
        1 for o in blocked_outputs if (o or {}).get("blocked_by") == "agent_disabled"
    )

    sched_rows = (
        await db.execute(
            select(ScheduledOperation.name, ScheduledOperationExecution.status, func.count())
            .join(
                ScheduledOperation, ScheduledOperation.id == ScheduledOperationExecution.schedule_id
            )
            .where(*_in(ScheduledOperationExecution.scheduled_for, p))
            .group_by(ScheduledOperation.name, ScheduledOperationExecution.status)
        )
    ).all()

    runs = (
        await db.scalars(
            select(OrchestrationRun)
            .where(*run_where)
            .order_by(OrchestrationRun.created_at.desc())
            .limit(100)
        )
    ).all()
    daily = await _bucket_counts(
        db, select(OrchestrationRun.id).where(*run_where), OrchestrationRun.created_at, p
    )

    return {
        "total": total,
        "by_status": by_status,
        "by_priority": by_priority,
        "by_class": by_class,
        "by_trigger": by_trigger,
        "escalated_total": escalated_total,
        "escalations": escalations,
        "agents": agents,
        "deps": deps,
        "disabled_blocks": disabled_blocks,
        "sched": sched_rows,
        "runs": runs,
        "daily": daily,
    }


# --------------------------------------------------------------------------- #
# Security & access
# --------------------------------------------------------------------------- #

ADMIN_CATEGORIES = ("user_management", "role_management", "configuration", "operations")
REASON_LABELS = {
    "bad_password": "Wrong password",
    "unknown_user": "Unknown account",
    "locked": "Account locked",
    "disabled": "Account disabled",
    "rate_limited": "Rate limited",
    "no_local_password": "No local password (external IdP)",
}


async def security_access(db: AsyncSession, p: Period) -> dict[str, Any]:
    await agent_mod.refresh_dependencies(db)
    w = _in(AuditLog.occurred_at, p)
    login = [*w, AuditLog.action == "auth.login"]
    stage = AuditLog.details["stage"].astext

    async def count(*conds: Any) -> int:
        return int(await db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0)

    completed = await count(*login, AuditLog.outcome == "success", stage == "complete")
    mfa_ok = await count(*w, AuditLog.action == "auth.mfa_verify", AuditLog.outcome == "success")
    failed = await count(*login, AuditLog.outcome == "failure")
    mfa_failed = await count(
        *w, AuditLog.action == "auth.mfa_verify", AuditLog.outcome == "failure"
    )
    lockouts = await count(*w, AuditLog.action == "auth.lockout")
    denied = await count(*w, AuditLog.action == "access.denied")
    pw_changes = await count(
        *w, AuditLog.action == "auth.password_change", AuditLog.outcome == "success"
    )

    reason = AuditLog.details["reason"].astext
    reasons = (
        await db.execute(
            select(reason, func.count())
            .where(*login, AuditLog.outcome == "failure")
            .group_by(reason)
            .order_by(func.count().desc())
        )
    ).all()
    top_accounts = (
        await db.execute(
            select(AuditLog.actor_label, func.count())
            .where(*login, AuditLog.outcome == "failure")
            .group_by(AuditLog.actor_label)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    ip = func.host(AuditLog.actor_ip)
    top_ips = (
        await db.execute(
            select(ip, func.count())
            .where(*login, AuditLog.outcome == "failure", AuditLog.actor_ip.is_not(None))
            .group_by(ip)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    path = AuditLog.details["path"].astext
    denied_paths = (
        await db.execute(
            select(path, func.count())
            .where(*w, AuditLog.action == "access.denied")
            .group_by(path)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()
    success_series = await _bucket_counts(
        db,
        select(AuditLog.id).where(*login, AuditLog.outcome == "success", stage == "complete"),
        AuditLog.occurred_at,
        p,
    )
    mfa_series = await _bucket_counts(
        db,
        select(AuditLog.id).where(
            *w, AuditLog.action == "auth.mfa_verify", AuditLog.outcome == "success"
        ),
        AuditLog.occurred_at,
        p,
    )
    failure_series = await _bucket_counts(
        db,
        select(AuditLog.id).where(*login, AuditLog.outcome == "failure"),
        AuditLog.occurred_at,
        p,
    )

    admin_where = [
        *w,
        or_(AuditLog.category.in_(ADMIN_CATEGORIES), AuditLog.action == "agent.update"),
    ]
    admin_total = await count(*admin_where)
    admin = (
        await db.scalars(
            select(AuditLog)
            .where(*admin_where)
            .order_by(AuditLog.occurred_at)
            .limit(ADMIN_ROW_LIMIT)
        )
    ).all()

    # Posture snapshot (state at generation time, not historical).
    active = await db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(True)))
    with_mfa = await db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.is_active.is_(True), User.mfa_enabled.is_(True))
    )
    disabled = await db.scalar(
        select(func.count()).select_from(User).where(User.is_active.is_(False))
    )
    privileged_roles = select(RolePermission.role_id).where(
        RolePermission.permission_code.in_(PRIVILEGED_PERMISSION_CODES)
    )
    priv = (
        await db.execute(
            select(User.full_name, User.email, User.mfa_enabled, func.string_agg(Role.name, ", "))
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                User.is_active.is_(True), Role.is_active.is_(True), Role.id.in_(privileged_roles)
            )
            .group_by(User.id, User.full_name, User.email, User.mfa_enabled)
            .order_by(User.full_name)
        )
    ).all()
    return {
        "completed": completed + mfa_ok,
        "failed": failed,
        "mfa_failed": mfa_failed,
        "lockouts": lockouts,
        "denied": denied,
        "pw_changes": pw_changes,
        "reasons": reasons,
        "top_accounts": top_accounts,
        "top_ips": top_ips,
        "denied_paths": denied_paths,
        "success_series": {
            k: success_series.get(k, 0) + mfa_series.get(k, 0)
            for k in set(success_series) | set(mfa_series)
        },
        "failure_series": failure_series,
        "admin": admin,
        "admin_total": admin_total,
        "active": int(active or 0),
        "with_mfa": int(with_mfa or 0),
        "disabled": int(disabled or 0),
        "privileged": priv,
    }


def security_access_doc(
    d: dict[str, Any], p: Period
) -> tuple[list[Kpi], list[str], list[CoverageItem], list[Section]]:
    attempts = d["completed"] + d["failed"]
    kpis = [
        Kpi("Successful sign-ins", str(d["completed"]), "password + MFA where enrolled", "success"),
        Kpi(
            "Failed sign-ins",
            str(d["failed"]),
            f"{_pct(d['failed'], attempts)} of attempts",
            "high" if d["failed"] else "default",
        ),
        Kpi(
            "Account lockouts",
            str(d["lockouts"]),
            "threshold reached",
            "critical" if d["lockouts"] else "default",
        ),
        Kpi(
            "MFA coverage",
            _pct(d["with_mfa"], d["active"]),
            f"{d['with_mfa']} of {d['active']} active users",
            "success" if d["active"] and d["with_mfa"] == d["active"] else "warning",
        ),
    ]
    hl = [
        f"{attempts} password sign-in attempt(s) were recorded; {d['failed']} failed.",
    ]
    if d["reasons"]:
        r, n = d["reasons"][0]
        hl.append(f"The most common failure reason was '{REASON_LABELS.get(r or '', r)}' ({n}).")
    if d["lockouts"]:
        hl.append(f"{d['lockouts']} account lockout(s) occurred after repeated failures.")
    if d["denied"]:
        hl.append(f"{d['denied']} request(s) were denied by authorization controls.")
    without = d["active"] - d["with_mfa"]
    if without:
        hl.append(f"{without} active user(s) have not enrolled MFA (state at generation time).")
    no_mfa_priv = [x for x in d["privileged"] if not x[2]]
    if no_mfa_priv:
        hl.append(f"{len(no_mfa_priv)} privileged account(s) do not use MFA.")
    hl.append(f"{d['admin_total']} administrative change(s) were recorded in the audit log.")

    coverage = [
        CoverageItem(
            "VEXORA platform authentication and authorization", True, "Append-only audit log"
        ),
        CoverageItem("Administrative changes", True, "Append-only audit log"),
        CoverageItem(
            "Account posture (MFA, privileged accounts)",
            True,
            "Snapshot at generation time, not historical",
        ),
        CoverageItem(
            "Organisation-wide authentication (AD, VPN, endpoints)",
            agent_mod.dependency_available("telemetry"),
            "Requires a connected SIEM; this report covers VEXORA access only",
        ),
    ]
    buckets = p.bucket_labels()
    sections = [
        Section(
            "Sign-in activity",
            f"Per {p.bucket} in {p.tz.key}.",
            [
                StackedSeries(
                    "Sign-ins",
                    [lbl for _, lbl in buckets],
                    [
                        (
                            "Successful",
                            "success",
                            [d["success_series"].get(b, 0) for b, _ in buckets],
                        ),
                        ("Failed", "critical", [d["failure_series"].get(b, 0) for b, _ in buckets]),
                    ],
                ),
                Bars(
                    "Failure reasons",
                    [
                        (REASON_LABELS.get(r or "", r or "unspecified"), int(n))
                        for r, n in d["reasons"]
                    ],
                    tone="critical",
                    empty_text="No failed sign-in in this period.",
                ),
                Table(
                    "Accounts with most failed sign-ins",
                    ["Account identifier", "Failures"],
                    [[a or "—", str(n)] for a, n in d["top_accounts"]],
                    widths=[4, 1],
                    mono_columns=(0,),
                    empty_text="No failed sign-in in this period.",
                    note="Identifiers are recorded as submitted, including non-existent accounts.",
                ),
                Table(
                    "Source addresses of failed sign-ins",
                    ["IP address", "Failures"],
                    [[ip or "—", str(n)] for ip, n in d["top_ips"]],
                    widths=[4, 1],
                    mono_columns=(0,),
                    empty_text="No failed sign-in in this period.",
                ),
            ],
        ),
        Section(
            "Access control",
            None,
            [
                KpiRow(
                    [
                        Kpi("Access denied", str(d["denied"]), "permission or CSRF checks"),
                        Kpi("MFA failures", str(d["mfa_failed"]), "invalid verification codes"),
                        Kpi("Password changes", str(d["pw_changes"]), "user-initiated"),
                    ]
                ),
                Table(
                    "Most denied endpoints",
                    ["Endpoint", "Denials"],
                    [[x or "—", str(n)] for x, n in d["denied_paths"]],
                    widths=[4, 1],
                    mono_columns=(0,),
                    empty_text="No denied request in this period.",
                ),
            ],
        ),
        Section(
            "Account posture",
            "State at the time the report was generated.",
            [
                KpiRow(
                    [
                        Kpi("Active users", str(d["active"])),
                        Kpi(
                            "Without MFA",
                            str(d["active"] - d["with_mfa"]),
                            tone="warning" if d["active"] - d["with_mfa"] else "success",
                        ),
                        Kpi("Disabled users", str(d["disabled"])),
                    ]
                ),
                Table(
                    "Accounts with privileged permissions",
                    ["Name", "E-mail", "Roles", "MFA"],
                    [[n, e, r, "Yes" if m else "No"] for n, e, m, r in d["privileged"]],
                    widths=[1.6, 2.2, 2.4, 0.6],
                    empty_text="No active account holds privileged permissions.",
                ),
                *(
                    [
                        Callout(
                            "Privileged accounts without MFA",
                            [f"{n} ({e})" for n, e, m, _ in d["privileged"] if not m],
                            "warning",
                        )
                    ]
                    if any(not x[2] for x in d["privileged"])
                    else []
                ),
            ],
        ),
        Section(
            "Administrative changes",
            "User, role, configuration and automation changes.",
            [
                Table(
                    None,
                    ["Time", "Actor", "Change", "Target"],
                    [
                        [
                            p.fmt(a.occurred_at),
                            a.actor_label or "system",
                            action_label(a.action),
                            f"{a.resource_type or ''} {a.resource_id or ''}".strip()[:60],
                        ]
                        for a in d["admin"]
                    ],
                    widths=[1.3, 2, 1.8, 2.2],
                    mono_columns=(3,),
                    note=(
                        f"Showing the first {ADMIN_ROW_LIMIT} of {d['admin_total']} changes."
                        if d["admin_total"] > ADMIN_ROW_LIMIT
                        else None
                    ),
                    empty_text="No administrative change in this period.",
                ),
            ],
        ),
    ]
    return kpis, hl, coverage, sections


# --------------------------------------------------------------------------- #
# Audit trail
# --------------------------------------------------------------------------- #


async def audit_trail(db: AsyncSession, p: Period, categories: list[str] | None) -> dict[str, Any]:
    w = _in(AuditLog.occurred_at, p)
    if categories:
        w.append(AuditLog.category.in_(categories))
    by_cat = (
        await db.execute(
            select(AuditLog.category, func.count())
            .where(*w)
            .group_by(AuditLog.category)
            .order_by(func.count().desc())
        )
    ).all()
    by_outcome = (
        await db.execute(
            select(AuditLog.outcome, func.count())
            .where(*w)
            .group_by(AuditLog.outcome)
            .order_by(func.count().desc())
        )
    ).all()
    total = sum(n for _, n in by_cat)
    rows = (
        await db.scalars(
            select(AuditLog)
            .where(*w)
            .order_by(AuditLog.occurred_at, AuditLog.id)
            .limit(AUDIT_ROW_LIMIT)
        )
    ).all()
    actors = int(
        await db.scalar(select(func.count(func.distinct(AuditLog.actor_label))).where(*w)) or 0
    )
    return {
        "by_cat": by_cat,
        "by_outcome": by_outcome,
        "total": total,
        "rows": rows,
        "actors": actors,
        "categories": categories,
    }


def audit_trail_doc(
    d: dict[str, Any], p: Period
) -> tuple[list[Kpi], list[str], list[CoverageItem], list[Section]]:
    outcomes = dict(d["by_outcome"])
    kpis = [
        Kpi("Audit entries", str(d["total"])),
        Kpi("Distinct actors", str(d["actors"])),
        Kpi(
            "Failures",
            str(outcomes.get("failure", 0)),
            tone="high" if outcomes.get("failure") else "default",
        ),
        Kpi(
            "Denied",
            str(outcomes.get("denied", 0)),
            tone="critical" if outcomes.get("denied") else "default",
        ),
    ]
    scope = ", ".join(d["categories"]) if d["categories"] else "all categories"
    hl = [f"{d['total']} audit entr{'y' if d['total'] == 1 else 'ies'} recorded for {scope}."]
    truncated = d["total"] > AUDIT_ROW_LIMIT
    if truncated:
        hl.append(
            f"The entry listing is limited to the first {AUDIT_ROW_LIMIT} entries; "
            "narrow the period or categories for a complete extract."
        )
    hl.append("The audit log is append-only: the database rejects updates and deletions.")
    coverage = [
        CoverageItem("VEXORA audit log", True, f"Categories: {scope}"),
        CoverageItem(
            "Complete entry listing",
            not truncated,
            f"Truncated at {AUDIT_ROW_LIMIT} entries" if truncated else "All entries listed",
        ),
    ]
    sections = [
        Section(
            "Summary",
            None,
            [
                Bars(
                    "Entries by category", [(c.replace("_", " "), int(n)) for c, n in d["by_cat"]]
                ),
                Bars("Entries by outcome", [(o, int(n)) for o, n in d["by_outcome"]], tone="info"),
            ],
        ),
        Section(
            "Audit entries",
            f"Chronological, timestamps in {p.tz.key}.",
            [
                Table(
                    None,
                    ["Time", "Category", "Event", "Outcome", "Actor", "Source IP", "Resource"],
                    [
                        [
                            p.fmt(a.occurred_at),
                            a.category.replace("_", " "),
                            action_label(a.action),
                            a.outcome,
                            a.actor_label or "system",
                            str(a.actor_ip) if a.actor_ip else "—",
                            f"{a.resource_type or ''}:{(a.resource_id or '')[:8]}"
                            if a.resource_type
                            else "—",
                        ]
                        for a in d["rows"]
                    ],
                    widths=[1.25, 1.1, 1.6, 0.75, 1.9, 1, 1.1],
                    mono_columns=(5, 6),
                    note=(
                        f"Showing the first {AUDIT_ROW_LIMIT} of {d['total']} entries."
                        if truncated
                        else None
                    ),
                    empty_text="No audit entry in this period.",
                ),
            ],
        ),
    ]
    return kpis, hl, coverage, sections
