"""Auto Triage settings (system_settings "triage_settings"); safe defaults when absent."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

KEY = "triage_settings"


class TriageSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    # alerts below the severity threshold with at least this pre-score still get AI triage
    promote_prescore: int | None = Field(default=None, ge=40, le=100)
    # open an incident automatically when AI triage concludes "needs investigation":
    # off | needs_investigation | confident (needs investigation + AI verdict with high confidence)
    auto_ticket: Literal["off", "needs_investigation", "confident"] = "off"
    auto_ticket_min_severity: Literal["low", "medium", "high", "critical"] = "high"
    # every alert being or already investigated (by the AI or an analyst) goes into a case
    auto_case: bool = True
    # when an AI analysis finishes with a verdict, conclude the case (marked "by AI", the
    # analyst confirms or changes it): off | confident (medium or high confidence) | always
    ai_conclude: Literal["off", "confident", "always"] = "confident"


async def load(db: AsyncSession) -> dict[str, Any]:
    from vexora.core.settings.models import SystemSetting

    row = await db.get(SystemSetting, KEY)
    return TriageSettings.model_validate(row.value if row else {}).model_dump()
