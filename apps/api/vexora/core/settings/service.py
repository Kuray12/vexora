"""Typed platform settings stored as JSON rows in ``system_settings``."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow


class OrganizationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=200)


class SecuritySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_idle_minutes: int = Field(default=60, ge=5, le=1440)
    session_absolute_hours: int = Field(default=12, ge=1, le=72)
    remember_me_days: int = Field(default=7, ge=1, le=30)
    lockout_threshold: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    password_min_length: int = Field(default=12, ge=12, le=128)
    mfa_required: bool = False
    # e-mail password reset for local accounts; needs an e-mail channel and the public URL
    self_service_password_reset: bool = False
    # The e-mail notification channel that sends account mail (password reset links). Pinned
    # here (settings.manage) so that integrations.* holders cannot choose the reset transport.
    account_mail_channel_id: str | None = None

    @field_validator("account_mail_channel_id")
    @classmethod
    def _channel_id(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        try:
            return str(uuid.UUID(v.strip()))
        except ValueError as exc:
            raise ValueError("must be a notification channel id") from exc


RETENTION_MINIMUM = {
    "audit_days": 90,
    "closed_alert_days": 30,
    "copilot_days": 7,
    "hunt_run_days": 7,
    "archive_days": 30,
    "case_days": 90,
    "incident_days": 180,
    "response_action_days": 180,
    "operational_days": 30,
}


# Recommended periods, the defaults of a new installation (installations from before 1.1 keep
# their explicit values, see migration d8e4b1c7f2a9). Audit log 12 months (PCI DSS 10.5.1,
# common ISO 27001 practice); closed alerts 6 months, enough for trend and recurrence review;
# Copilot conversations and hunt results 90 days. Raise them where a regulation asks for more.
RETENTION_RECOMMENDED = {
    "audit_days": 365,
    "closed_alert_days": 180,
    "copilot_days": 90,
    "hunt_run_days": 90,
    # Concluded / closed cases not linked to an incident.
    "case_days": 365,
    # Closed incidents without evidence; only with the archive to the storage provider on.
    "incident_days": 730,
    # Finished response actions not tied to a kept incident or a pending automatic reversal.
    "response_action_days": 730,
    # Sync jobs, AI calls, orchestration / playbook / skill runs, notification deliveries,
    # schedule executions and detection hits.
    "operational_days": 90,
}


class RetentionSettings(BaseModel):
    """Days to keep; 0 = keep forever. Audit logs: at least 90 days (also enforced by the
    database). Defaults are the recommended periods."""

    model_config = ConfigDict(extra="forbid")
    audit_days: int = RETENTION_RECOMMENDED["audit_days"]
    # resolved / false-positive alerts not linked to a case
    closed_alert_days: int = RETENTION_RECOMMENDED["closed_alert_days"]
    copilot_days: int = RETENTION_RECOMMENDED["copilot_days"]
    hunt_run_days: int = RETENTION_RECOMMENDED["hunt_run_days"]
    case_days: int = RETENTION_RECOMMENDED["case_days"]
    incident_days: int = RETENTION_RECOMMENDED["incident_days"]
    response_action_days: int = RETENTION_RECOMMENDED["response_action_days"]
    operational_days: int = RETENTION_RECOMMENDED["operational_days"]
    # Send data past its period to the active storage provider (encrypted) before deleting it.
    archive_to_storage: bool = False
    # Retention archives older than this are deleted from the storage provider (blob and
    # record, audited); 0 = keep archives forever.
    archive_days: int = 0

    @field_validator(
        "audit_days",
        "closed_alert_days",
        "copilot_days",
        "hunt_run_days",
        "archive_days",
        "case_days",
        "incident_days",
        "response_action_days",
        "operational_days",
    )
    @classmethod
    def _period(cls, v: int, info: Any) -> int:
        minimum = RETENTION_MINIMUM[info.field_name]
        if v != 0 and not minimum <= v <= 3650:
            raise ValueError(f"0 (keep forever) or {minimum}-3650 days")
        return v


class UpdateSettings(BaseModel):
    """Update channel and automatic installation policy (times in UTC)."""

    model_config = ConfigDict(extra="forbid")
    channel: Literal["stable", "beta"] = "stable"
    # off: notify only · security: install security releases automatically · all
    auto_install: Literal["off", "security", "all"] = "off"
    window_start_hour: int = Field(default=18, ge=0, le=23)
    window_hours: int = Field(default=4, ge=1, le=12)


class IncidentTargets(BaseModel):
    """Minutes from the incident's creation to each lifecycle stage."""

    model_config = ConfigDict(extra="forbid")
    acknowledge_minutes: int = Field(ge=1, le=43200)
    contain_minutes: int = Field(ge=1, le=129600)
    close_minutes: int = Field(ge=1, le=525600)

    @field_validator("close_minutes")
    @classmethod
    def _order(cls, v: int, info: Any) -> int:
        ack, contain = info.data.get("acknowledge_minutes"), info.data.get("contain_minutes")
        if ack is not None and contain is not None and not ack <= contain <= v:
            raise ValueError("targets must not decrease: acknowledge <= contain <= close")
        return v


def _incident_defaults() -> dict[str, IncidentTargets]:
    # Common SOC service levels; every value can be changed in Settings → SLA.
    d = {
        "P1": (15, 240, 1440),
        "P2": (60, 480, 4320),
        "P3": (240, 1440, 10080),
        "P4": (1440, 4320, 43200),
    }
    return {
        k: IncidentTargets(acknowledge_minutes=a, contain_minutes=c, close_minutes=x)
        for k, (a, c, x) in d.items()
    }


class CaseTargets(BaseModel):
    """Minutes from a case's creation to the verdict, per case severity."""

    model_config = ConfigDict(extra="forbid")
    critical: int = Field(default=240, ge=1, le=525600)
    high: int = Field(default=480, ge=1, le=525600)
    medium: int = Field(default=1440, ge=1, le=525600)
    low: int = Field(default=4320, ge=1, le=525600)
    informational: int = Field(default=10080, ge=1, le=525600)


class SlaSettings(BaseModel):
    """Service-level targets. Off by default; ``enabled_since`` is set when switched on."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    enabled_since: str | None = None  # ISO time; only items created after it are tracked
    at_risk_percent: int = Field(default=25, ge=5, le=75)
    incident: dict[str, IncidentTargets] = Field(default_factory=_incident_defaults)
    case: CaseTargets = Field(default_factory=CaseTargets)

    @field_validator("incident")
    @classmethod
    def _priorities(cls, v: dict[str, IncidentTargets]) -> dict[str, IncidentTargets]:
        if set(v) != {"P1", "P2", "P3", "P4"}:
            raise ValueError("targets are required for P1, P2, P3 and P4")
        return v


class PlatformSettings(BaseModel):
    organization: OrganizationSettings = Field(default_factory=OrganizationSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    updates: UpdateSettings = Field(default_factory=UpdateSettings)
    sla: SlaSettings = Field(default_factory=SlaSettings)


class OrganizationPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, max_length=200)


class SecurityPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_idle_minutes: int | None = Field(default=None, ge=5, le=1440)
    session_absolute_hours: int | None = Field(default=None, ge=1, le=72)
    remember_me_days: int | None = Field(default=None, ge=1, le=30)
    lockout_threshold: int | None = Field(default=None, ge=3, le=20)
    lockout_minutes: int | None = Field(default=None, ge=1, le=1440)
    password_min_length: int | None = Field(default=None, ge=12, le=128)
    mfa_required: bool | None = None
    self_service_password_reset: bool | None = None
    account_mail_channel_id: str | None = Field(default=None, max_length=64)  # "" unpins


class RetentionPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_days: int | None = None
    closed_alert_days: int | None = None
    copilot_days: int | None = None
    hunt_run_days: int | None = None
    case_days: int | None = None
    incident_days: int | None = None
    response_action_days: int | None = None
    operational_days: int | None = None
    archive_to_storage: bool | None = None
    archive_days: int | None = None


class UpdatesPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channel: Literal["stable", "beta"] | None = None
    auto_install: Literal["off", "security", "all"] | None = None
    window_start_hour: int | None = Field(default=None, ge=0, le=23)
    window_hours: int | None = Field(default=None, ge=1, le=12)


class SlaPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    at_risk_percent: int | None = Field(default=None, ge=5, le=75)
    incident: dict[str, IncidentTargets] | None = None
    case: CaseTargets | None = None


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization: OrganizationPatch | None = None
    security: SecurityPatch | None = None
    retention: RetentionPatch | None = None
    updates: UpdatesPatch | None = None
    sla: SlaPatch | None = None


_SECTIONS: dict[str, type[BaseModel]] = {
    "organization": OrganizationSettings,
    "security": SecuritySettings,
    "retention": RetentionSettings,
    "updates": UpdateSettings,
    "sla": SlaSettings,
}


async def _check_account_mail_channel(db: AsyncSession, cid: str | None) -> None:
    if cid is None:
        return
    from vexora.integrations.notify.models import NotificationChannel

    ch = await db.get(NotificationChannel, uuid.UUID(cid))
    if ch is None or ch.kind != "email":
        raise ValidationFailed(
            "security.account_mail_channel_id: choose an existing e-mail notification channel"
        )


async def load(db: AsyncSession) -> PlatformSettings:
    rows = {r.key: r.value for r in (await db.scalars(select(SystemSetting))).all()}
    data: dict[str, Any] = {}
    for key, model in _SECTIONS.items():
        stored = rows.get(key) or {}
        # Unknown/obsolete keys are ignored so upgrades never brick the platform.
        known = {k: v for k, v in stored.items() if k in model.model_fields}
        data[key] = model.model_validate(known)
    return PlatformSettings.model_validate(data)


async def update(db: AsyncSession, actor: Actor, patch: SettingsPatch) -> PlatformSettings:
    # Serialise settings changes: each PATCH merges into the stored section, so two concurrent
    # ones (e.g. two panels saving at once) must not read the same "before" and lose a change.
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtext('vexora.settings'))"))
    current = await load(db)
    changes: dict[str, dict[str, Any]] = {}
    for section, section_patch in (
        ("organization", patch.organization),
        ("security", patch.security),
        ("retention", patch.retention),
        ("updates", patch.updates),
        ("sla", patch.sla),
    ):
        if section_patch is None:
            continue
        before = getattr(current, section).model_dump()
        updates = section_patch.model_dump(exclude_none=True)
        if section == "sla" and updates.get("enabled") and not before["enabled"]:
            # Tracking starts now: older incidents and cases are not measured retroactively.
            updates["enabled_since"] = utcnow().isoformat()
        if section == "organization" and "name" in updates:
            updates["name"] = updates["name"].strip()
        try:
            after = _SECTIONS[section].model_validate({**before, **updates}).model_dump()
        except ValidationError as exc:
            raise ValidationFailed(
                "; ".join(f"{section}.{e['loc'][0]}: {e['msg']}" for e in exc.errors())
            ) from exc
        diff = {k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]}
        if not diff:
            continue
        if section == "security" and "account_mail_channel_id" in diff:
            await _check_account_mail_channel(db, after["account_mail_channel_id"])
        changes[section] = diff
        row = await db.get(SystemSetting, section)
        if row is None:
            db.add(SystemSetting(key=section, value=after, updated_by_id=actor.user_id))
        else:
            row.value = after
            row.updated_by_id = actor.user_id
    if changes:
        audit.record(
            db,
            category="configuration",
            action="settings.update",
            actor=actor,
            resource_type="settings",
            resource_id=",".join(changes),
            details={"changes": changes},
        )
        await db.commit()
    return await load(db)
