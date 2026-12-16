"""System API: version, updates (check / install / offline bundle) and support bundle."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser as PushMultipartParser
from python_multipart.multipart import parse_options_header
from sqlalchemy.ext.asyncio import AsyncSession

import vexora
from vexora.api.errors import AppError, Conflict, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, current_auth, require_permission
from vexora.core.system import support, updates
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/system", tags=["system"])
DB = Annotated[AsyncSession, Depends(get_db)]
MAX_BUNDLE = 8 * 1024**3  # 8 GB
# Whole multipart body: the bundle plus room for the boundary and part headers.
MAX_BUNDLE_BODY = MAX_BUNDLE + 1024 * 1024


def _too_large() -> AppError:
    return AppError(
        "Bundle larger than 8 GB.",
        code="payload_too_large",
        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
    )


async def _bundle_body_cap(request: Request) -> None:
    """Refuse a declared Content-Length over the cap before auth, without reading the body."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BUNDLE_BODY:
        raise _too_large()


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
    request: Request,
    db: DB,
    _cap: None = Depends(_bundle_body_cap),
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> dict[str, Any]:
    """Offline update for air-gapped installations (bundle built by release/release.py).

    Multipart field ``file``. The body is parsed here, after the permission check (no File()
    parameter, which FastAPI would read and spool to disk before running the dependencies),
    and the file part is streamed straight into the bundles directory.
    """
    target_dir = updates.updates_dir() / "bundles"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Conflict(
            "The updates directory is not available: install the updater agent.",
            code="updater_missing",
        ) from exc
    path = target_dir / f"{uuid.uuid4().hex}.tar"
    try:
        await _stream_bundle(request, path)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return await updates.accept_bundle(db, auth.actor, path)


async def _stream_bundle(request: Request, path: Path) -> None:
    """Write the multipart 'file' part straight to ``path``: no temporary spool file.

    Only one file part is accepted; other (form) parts are limited to 64 KiB in total.
    """
    ctype, params = parse_options_header(request.headers.get("content-type", ""))
    boundary = params.get(b"boundary")
    if ctype != b"multipart/form-data" or not boundary:
        raise ValidationFailed("Expected a multipart/form-data upload with a 'file' field.")

    st: dict[str, Any] = {"field": b"", "value": b"", "headers": {}, "writing": False}
    counts = {"body": 0, "file": 0, "other": 0, "files": 0}

    with path.open("wb") as out:

        def on_part_begin() -> None:
            st["headers"] = {}

        def on_header_field(data: bytes, start: int, end: int) -> None:
            st["field"] += data[start:end]

        def on_header_value(data: bytes, start: int, end: int) -> None:
            st["value"] += data[start:end]

        def on_header_end() -> None:
            st["headers"][st["field"].lower()] = st["value"]
            st["field"] = st["value"] = b""

        def on_headers_finished() -> None:
            _, disp = parse_options_header(st["headers"].get(b"content-disposition", b""))
            is_file = disp.get(b"name") == b"file" and b"filename" in disp
            if is_file:
                counts["files"] += 1
                if counts["files"] > 1:
                    raise ValidationFailed("Upload exactly one bundle file.")
            st["writing"] = is_file

        def on_part_data(data: bytes, start: int, end: int) -> None:
            n = end - start
            if st["writing"]:
                counts["file"] += n
                if counts["file"] > MAX_BUNDLE:
                    raise Conflict("Bundle larger than 8 GB.")
                out.write(data[start:end])
            else:
                counts["other"] += n
                if counts["other"] > 64 * 1024:
                    raise ValidationFailed("Form fields too large.")

        def on_part_end() -> None:
            st["writing"] = False

        parser = PushMultipartParser(
            boundary,
            {
                "on_part_begin": on_part_begin,
                "on_header_field": on_header_field,
                "on_header_value": on_header_value,
                "on_header_end": on_header_end,
                "on_headers_finished": on_headers_finished,
                "on_part_data": on_part_data,
                "on_part_end": on_part_end,
            },
        )
        try:
            async for chunk in request.stream():
                counts["body"] += len(chunk)
                if counts["body"] > MAX_BUNDLE_BODY:
                    raise _too_large()
                parser.write(chunk)
            parser.finalize()
        except MultipartParseError as exc:
            raise ValidationFailed("Malformed multipart body.") from exc
    if counts["files"] != 1:
        raise ValidationFailed("A 'file' field is required.")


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
