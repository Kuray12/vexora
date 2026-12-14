"""Typed platform settings stored as JSON rows in ``system_settings``."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.api.errors import ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.settings.models import SystemSetting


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


RETENTION_MINIMUM = {
    "audit_days": 90,
    "closed_alert_days": 30,
    "copilot_days": 7,
    "hunt_run_days": 7,
}


class RetentionSettings(BaseModel):
    """Days to keep; 0 = keep forever. Audit logs: at least 90 days (also enforced by the
    database)."""

    model_config = ConfigDict(extra="forbid")
    audit_days: int = 0
    closed_alert_days: int = 0  # resolved / false-positive alerts not linked to a case
    copilot_days: int = 0
    hunt_run_days: int = 0

    @field_validator("audit_days", "closed_alert_days", "copilot_days", "hunt_run_days")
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


class PlatformSettings(BaseModel):
    organization: OrganizationSettings = Field(default_factory=OrganizationSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    updates: UpdateSettings = Field(default_factory=UpdateSettings)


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


class RetentionPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_days: int | None = None
    closed_alert_days: int | None = None
    copilot_days: int | None = None
    hunt_run_days: int | None = None


class UpdatesPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channel: Literal["stable", "beta"] | None = None
    auto_install: Literal["off", "security", "all"] | None = None
    window_start_hour: int | None = Field(default=None, ge=0, le=23)
    window_hours: int | None = Field(default=None, ge=1, le=12)


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization: OrganizationPatch | None = None
    security: SecurityPatch | None = None
    retention: RetentionPatch | None = None
    updates: UpdatesPatch | None = None


_SECTIONS: dict[str, type[BaseModel]] = {
    "organization": OrganizationSettings,
    "security": SecuritySettings,
    "retention": RetentionSettings,
    "updates": UpdateSettings,
}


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
    current = await load(db)
    changes: dict[str, dict[str, Any]] = {}
    for section, section_patch in (
        ("organization", patch.organization),
        ("security", patch.security),
        ("retention", patch.retention),
        ("updates", patch.updates),
    ):
        if section_patch is None:
            continue
        before = getattr(current, section).model_dump()
        updates = section_patch.model_dump(exclude_none=True)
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
