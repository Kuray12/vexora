"""System API: version, updates (check / install / offline bundle) and support bundle."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

import vexora
from vexora.api.errors import Conflict
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, current_auth, require_permission
from vexora.core.system import support, updates
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/system", tags=["system"])
DB = Annotated[AsyncSession, Depends(get_db)]
MAX_BUNDLE = 8 * 1024**3  # 8 GB


@router.get("/version")
async def version(_: AuthContext = Depends(current_auth)) -> dict[str, str]:
    return {"version": vexora.__version__}


@router.get("/updates")
async def update_status(
    db: DB, _: AuthContext = Depends(require_permission("settings.read"))
) -> dict[str, Any]:
    return await updates.status(db)


@router.post("/updates/check")
async def check_updates(
    db: DB, auth: AuthContext = Depends(require_permission("settings.manage"))
) -> dict[str, Any]:
    if updates.git_mode():
        updates.request_git_check()
        return {"requested": True, "mode": "git"}
    res = await updates.check(db)
    audit.record(
        db,
        category="configuration",
        action="system.update_check",
        actor=auth.actor,
        details={"next": (res.get("next") or {}).get("version"), "error": res.get("error")},
    )
    await db.commit()
    return {k: v for k, v in res.items() if k != "next_signed"}


class InstallIn(BaseModel):
    version: str = Field(min_length=5, max_length=40)


@router.post("/updates/install", status_code=202)
async def install(
    body: InstallIn, db: DB, auth: AuthContext = Depends(require_permission("settings.manage"))
) -> dict[str, Any]:
    return await updates.request_install(db, auth.actor, body.version)


class GitInstallIn(BaseModel):
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")


@router.post("/updates/install-git", status_code=202)
async def install_git(
    body: GitInstallIn, db: DB, auth: AuthContext = Depends(require_permission("settings.manage"))
) -> dict[str, Any]:
    """Git mode: fast-forward to the fetched commit, build, migrate and switch."""
    return await updates.request_git_install(db, auth.actor, body.commit)


@router.post("/updates/bundle", status_code=202)
async def upload_bundle(
    db: DB,
    file: Annotated[UploadFile, File()],
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> dict[str, Any]:
    """Offline update for air-gapped installations (bundle built by release/release.py)."""
    target_dir = updates.updates_dir() / "bundles"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Conflict(
            "The updates directory is not available: install the updater agent.",
            code="updater_missing",
        ) from exc
    path = target_dir / f"{uuid.uuid4().hex}.tar"
    size = 0
    with path.open("wb") as out:
        while chunk := await file.read(4 * 1024 * 1024):
            size += len(chunk)
            if size > MAX_BUNDLE:
                out.close()
                path.unlink(missing_ok=True)
                raise Conflict("Bundle larger than 8 GB.")
            out.write(chunk)
    return await updates.accept_bundle(db, auth.actor, path)


@router.get("/support-bundle")
async def support_bundle(
    db: DB, auth: AuthContext = Depends(require_permission("settings.manage"))
) -> Response:
    data = await support.build(db)
    audit.record(
        db,
        category="configuration",
        action="system.support_bundle",
        actor=auth.actor,
        details={"bytes": len(data)},
    )
    await db.commit()
    name = f"vexora-support-{vexora.__version__}-{utcnow():%Y%m%d-%H%M}.zip"
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
        },
    )
