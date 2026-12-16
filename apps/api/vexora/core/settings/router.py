from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.errors import AppError, NotFound, PermissionDenied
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


@router.get("/retention/archives")
async def list_archives(
    db: DB,
    auth: AuthContext = Depends(require_permission("settings.read")),
    limit: int = 50,
) -> dict[str, Any]:
    """Archives written by retention, newest first, and the provider they go to."""
    from vexora.core import archive

    c = await archive.provider(db)
    rows = (
        await db.scalars(
            select(archive.RetentionArchive)
            .order_by(archive.RetentionArchive.created_at.desc())
            .limit(max(1, min(limit, 200)))
        )
    ).all()
    totals = dict(
        (
            await db.execute(
                select(
                    archive.RetentionArchive.dataset, func.sum(archive.RetentionArchive.rows)
                ).group_by(archive.RetentionArchive.dataset)
            )
        ).all()
    )
    return {
        "provider": {"name": c.name, "vendor": c.vendor} if c else None,
        "totals": {k: int(v or 0) for k, v in totals.items()},
        "items": [
            {
                "id": a.id,
                "dataset": a.dataset,
                "rows": a.rows,
                "oldest_at": a.oldest_at,
                "newest_at": a.newest_at,
                "provider": a.provider,
                "created_at": a.created_at,
                "can_download": archive.can_download(auth.permissions, a.dataset),
            }
            for a in rows
        ],
    }


@router.get("/retention/archives/{archive_id}/download")
async def download_archive(
    archive_id: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> Response:
    """The archive decrypted and integrity-checked: gzip-compressed JSON Lines."""
    from vexora.core import archive
    from vexora.core.audit import service as audit

    a = await db.get(archive.RetentionArchive, archive_id)
    if a is None:
        raise NotFound("Archive not found.")
    if not archive.can_download(auth.permissions, a.dataset):
        # The archive is a copy of data this account cannot read in the application.
        audit.record(
            db,
            category="authorization",
            action="access.denied",
            outcome="denied",
            actor=auth.actor,
            resource_type="retention_archive",
            resource_id=a.id,
            details={"dataset": a.dataset},
        )
        await db.commit()
        raise PermissionDenied(
            "You cannot download archives of this data.", code="archive_dataset_denied"
        )
    a, data = await archive.download(db, archive_id)
    audit.record(
        db,
        category="configuration",
        action="retention.archive_download",
        actor=auth.actor,
        resource_type="retention_archive",
        resource_id=a.id,
        details={"dataset": a.dataset, "rows": a.rows},
    )
    await db.commit()
    name = f"vexora-{a.dataset}-{a.created_at:%Y%m%d-%H%M%S}-{str(a.id)[:8]}.jsonl.gz"
    return Response(
        content=data,
        media_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.delete("/retention/archives/{archive_id}", status_code=204)
async def delete_archive(
    archive_id: uuid.UUID,
    db: DB,
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> Response:
    """Delete one archive: the blob from the storage provider, then its record (audited).

    Needs the same permissions as downloading it (the data's own read permission)."""
    from vexora.core import archive
    from vexora.core.audit import service as audit

    a = await db.get(archive.RetentionArchive, archive_id)
    if a is None:
        raise NotFound("Archive not found.")
    if not archive.can_download(auth.permissions, a.dataset):
        audit.record(
            db,
            category="authorization",
            action="access.denied",
            outcome="denied",
            actor=auth.actor,
            resource_type="retention_archive",
            resource_id=a.id,
            details={"dataset": a.dataset, "operation": "delete"},
        )
        await db.commit()
        raise PermissionDenied(
            "You cannot delete archives of this data.", code="archive_dataset_denied"
        )
    details = {
        "dataset": a.dataset,
        "rows": a.rows,
        "provider": a.provider,
        "created_at": a.created_at.isoformat(),
    }
    try:
        await archive.delete_archive(db, a)
    except archive.ArchiveDeleteFailed as exc:
        await db.rollback()
        raise AppError(str(exc), code="archive_delete_failed", status_code=502) from exc
    audit.record(
        db,
        category="configuration",
        action="retention.archive_delete",
        actor=auth.actor,
        resource_type="retention_archive",
        resource_id=archive_id,
        details=details,
    )
    await db.commit()
    return Response(status_code=204)
