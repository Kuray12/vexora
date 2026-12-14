from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.settings import service
from vexora.core.settings.service import PlatformSettings, SettingsPatch
from vexora.db.session import get_db

router = APIRouter(prefix="/settings", tags=["settings"])
DB = Annotated[AsyncSession, Depends(get_db)]


@router.get("", response_model=PlatformSettings)
async def get_settings_(
    db: DB, _: AuthContext = Depends(require_permission("settings.read"))
) -> PlatformSettings:
    return await service.load(db)


@router.patch("", response_model=PlatformSettings)
async def patch_settings(
    body: SettingsPatch, db: DB, auth: AuthContext = Depends(require_permission("settings.manage"))
) -> PlatformSettings:
    return await service.update(db, auth.actor, body)


@router.post("/retention/run")
async def run_retention(
    db: Annotated[AsyncSession, Depends(get_db)],
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> dict[str, object]:
    """Apply the configured retention periods now (otherwise the worker does it daily)."""
    from vexora.core import retention

    return {"deleted": await retention.run(db, auth.actor)}
