"""Dashboard aggregations, computed only from data that actually exists.

Each SOC widget is gated by its module permission. When a data source is missing
(e.g. no SIEM connector), the dashboard says so instead of showing zeros: "zero
alerts" and "no alert source connected" mean different things to an analyst.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import ValidationFailed
from vexora.core.audit.models import AuditLog
from vexora.core.audit.router import AuditOut, audit_out
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.identity.models import Session, User
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


class Capability(BaseModel):
    key: str
    label: str
    available: bool
    reason: str | None = None
    available_in_phase: int | None = None


class PlatformMetrics(BaseModel):
    active_users: int
    disabled_users: int
    locked_users: int
    active_sessions: int
    failed_logins: int
    users_without_mfa: int


class AlertMetrics(BaseModel):
    hours: int
    total: int
    by_severity: dict[str, int]
    orchestrated: int


class ConnectorHealth(BaseModel):
    name: str
    vendor: str
    enabled: bool
    health: str
    last_success_at: str | None
    last_error: str | None


class DashboardSummary(BaseModel):
    generated_at: str
    range: dict[str, Any]
    soc_capabilities: list[Capability]
    alerts: AlertMetrics | None = None
    soc: dict[str, Any] = {}
    platform: PlatformMetrics | None
    recent_security_activity: list[AuditOut] | None
    data_status: Literal["no_data_sources", "partial", "complete"]


NO_SIEM = Capability(
    key="alerts",
    label="Alerts, triage and MITRE coverage",
    available=False,
    reason="No SIEM connector configured (Integrations → SIEM Connectors)",
)


PRESETS = {"24h": (24, "24 hours"), "7d": (168, "7 days"), "30d": (720, "30 days"),
           "90d": (2160, "90 days")}  # fmt: skip


def resolve_range(preset: str | None, start: datetime | None, end: datetime | None) -> Any:
    """A preset, or a custom window of at most 90 days that stays inside the 90-day retention."""
    from vexora.reporting.dashboard.soc import RETENTION_DAYS, Range, last

    now = utcnow()
    if start is None and end is None:
        hours, label = PRESETS[preset or "7d"]
        return last(hours, label)
    if start is None or end is None:
        raise ValidationFailed("A custom range needs both a start and an end.")
    start = start if start.tzinfo else start.replace(tzinfo=UTC)
    end = end if end.tzinfo else end.replace(tzinfo=UTC)
    end = min(end, now)
    oldest = now - timedelta(days=RETENTION_DAYS)
    problems = []
    if start >= end:
        problems.append("the start must be before the end")
    if end - start > timedelta(days=RETENTION_DAYS):
        problems.append(f"a range can be at most {RETENTION_DAYS} days")
    if start < oldest - timedelta(minutes=5):
        problems.append(f"data is kept {RETENTION_DAYS} days: start on or after {oldest:%Y-%m-%d}")
    if end - start < timedelta(hours=1):
        problems.append("a range must be at least one hour")
    if problems:
        raise ValidationFailed("Invalid time range", details={"problems": problems})
    return Range(start, end, f"{start:%d %b %Y} - {end:%d %b %Y}")


@router.get("/summary", response_model=DashboardSummary)
async def summary(
    db: Annotated[AsyncSession, Depends(get_db)],
    auth: AuthContext = Depends(require_permission("dashboard.read")),
    range: Literal["24h", "7d", "30d", "90d"] | None = Query(None),
    start: datetime | None = Query(None),
    end: datetime | None = Query(None),
) -> DashboardSummary:
    rng = resolve_range(range, start, end)
    now = utcnow()
    platform: PlatformMetrics | None = None
    if "users.read" in auth.permissions:
        active = await db.scalar(select(func.count()).where(User.is_active.is_(True)))
        disabled = await db.scalar(select(func.count()).where(User.is_active.is_(False)))
        locked = await db.scalar(select(func.count()).where(User.locked_until > now))
        no_mfa = await db.scalar(
            select(func.count()).where(User.is_active.is_(True), User.mfa_enabled.is_(False))
        )
        sessions = await db.scalar(
            select(func.count()).where(
                Session.revoked_at.is_(None),
                Session.expires_at > now,
                Session.mfa_verified.is_(True),
            )
        )
        failed = await db.scalar(
            select(func.count()).where(
                AuditLog.action == "auth.login",
                AuditLog.outcome == "failure",
                AuditLog.occurred_at >= rng.start,
                AuditLog.occurred_at < rng.end,
            )
        )
        platform = PlatformMetrics(
            active_users=active or 0,
            disabled_users=disabled or 0,
            locked_users=locked or 0,
            active_sessions=sessions or 0,
            failed_logins=failed or 0,
            users_without_mfa=no_mfa or 0,
        )

    recent: list[AuditOut] | None = None
    if "audit.read" in auth.permissions:
        rows = await db.scalars(
            select(AuditLog)
            .where(
                AuditLog.category.in_(
                    (
                        "authentication",
                        "authorization",
                        "user_management",
                        "role_management",
                        "configuration",
                    )
                )
            )
            .order_by(AuditLog.occurred_at.desc())
            .limit(10)
        )
        recent = [audit_out(r) for r in rows.all()]

    from vexora.integrations.connectors.models import Connector
    from vexora.reporting.dashboard import soc
    from vexora.soc_operations.alerts.models import SEVERITIES, Alert

    has_siem = bool(await db.scalar(select(Connector.id).where(Connector.kind == "siem").limit(1)))
    any_source = bool(await db.scalar(select(Connector.id).limit(1)))
    # alerts may also come from EDR / firewall connectors that import alerts
    alert_source = has_siem or bool(
        await db.scalar(select(Alert.id).where(Alert.connector_id.is_not(None)).limit(1))
    )
    capabilities = [] if alert_source else [NO_SIEM]
    alerts: AlertMetrics | None = None
    widgets = await soc.build(db, auth.permissions, rng)
    if not alert_source:
        for k in ("alert_workflow", "mitre", "alert_trend", "triage_funnel", "top_assets"):
            widgets.pop(k, None)
    if alert_source:
        if "alerts.read" in auth.permissions:
            in_range = (Alert.event_time >= rng.start, Alert.event_time < rng.end)
            by_sev = dict(
                (
                    await db.execute(
                        select(Alert.severity, func.count())
                        .where(*in_range)
                        .group_by(Alert.severity)
                    )
                ).all()
            )
            orchestrated = await db.scalar(
                select(func.count())
                .select_from(Alert)
                .where(*in_range, Alert.orchestration_run_id.is_not(None))
            )
            alerts = AlertMetrics(
                hours=round(rng.span.total_seconds() / 3600),
                total=int(sum(by_sev.values())),
                by_severity={s: int(by_sev.get(s, 0)) for s in SEVERITIES},
                orchestrated=int(orchestrated or 0),
            )
    return DashboardSummary(
        generated_at=now.isoformat(),
        range=rng.out(),
        soc_capabilities=capabilities,
        alerts=alerts,
        soc=widgets,
        platform=platform,
        recent_security_activity=recent,
        data_status="complete"
        if alert_source
        else ("partial" if any_source else "no_data_sources"),
    )


class LayoutItem(BaseModel):
    id: str = Field(pattern=r"^[a-z_]{2,40}$")
    size: Literal["s", "m", "l"] = "m"


class LayoutIn(BaseModel):
    widgets: list[LayoutItem] = Field(max_length=40)


@router.get("/layout")
async def get_layout(
    db: Annotated[AsyncSession, Depends(get_db)],
    auth: AuthContext = Depends(require_permission("dashboard.read")),
) -> dict[str, Any]:
    """The user's saved layout, or null (the UI then shows the default layout)."""
    from vexora.reporting.dashboard.models import DashboardLayout

    row = await db.get(DashboardLayout, auth.actor.user_id)
    return {"widgets": row.layout if row else None}


@router.put("/layout")
async def put_layout(
    body: LayoutIn,
    db: Annotated[AsyncSession, Depends(get_db)],
    auth: AuthContext = Depends(require_permission("dashboard.read")),
) -> dict[str, Any]:
    from vexora.reporting.dashboard.models import DashboardLayout

    seen: set[str] = set()
    items = [i.model_dump() for i in body.widgets if not (i.id in seen or seen.add(i.id))]
    row = await db.get(DashboardLayout, auth.actor.user_id)
    if row is None:
        db.add(DashboardLayout(user_id=auth.actor.user_id, layout=items))
    else:
        row.layout, row.updated_at = items, utcnow()
    await db.commit()
    return {"widgets": items}


@router.delete("/layout", status_code=204)
async def reset_layout(
    db: Annotated[AsyncSession, Depends(get_db)],
    auth: AuthContext = Depends(require_permission("dashboard.read")),
) -> None:
    from vexora.reporting.dashboard.models import DashboardLayout

    row = await db.get(DashboardLayout, auth.actor.user_id)
    if row is not None:
        await db.delete(row)
        await db.commit()
