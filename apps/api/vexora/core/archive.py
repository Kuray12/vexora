"""Retention archive: data past its retention period goes to the storage provider first.

When ``retention.archive_to_storage`` is on, the daily retention run does, per dataset:

1. select up to ``BATCH`` rows past the period (oldest first),
2. write them as gzip-compressed JSON Lines (a header line, then one row per line),
3. encrypt (AES-256-GCM, key from the platform secret) and upload to the active storage
   provider (S3, Wasabi, MinIO, R2, …) as a ``StoredObject`` with purpose ``archive``,
4. record a ``RetentionArchive`` row (dataset, rows, oldest/newest time, object),
5. only then delete exactly those rows, provided they all still match the retention rule
   (otherwise the batch is rolled back and nothing is deleted), and commit.

If no storage provider is active, or an upload fails, nothing is deleted: the data stays in
the database until the next run.

Archives do not live forever: ``retention.archive_days`` deletes archives older than that
period on the daily run, and an administrator who may read the dataset can delete a single
archive (``DELETE /settings/retention/archives/{id}``). Either way the blob is removed from
the provider first and only then the record; both are audited.

Archives can be downloaded (decrypted, SHA-256 checked) from General Settings → Data
retention. The archive key is derived from the platform secret: keep a copy of
``VEXORA_SECRET_KEY`` (and old keys in the keyring) with your backups, or the archives
cannot be read.
"""

from __future__ import annotations

import base64
import gzip
import json
import logging
import uuid
from collections.abc import Callable, Sequence
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, and_, delete, func, select
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from vexora.api.context import Actor
from vexora.db.base import Base, UUIDPrimaryKey, utcnow

log = logging.getLogger("vexora.retention")
BATCH = 1000
MAX_BATCHES_PER_DATASET = 100  # ~100k rows per dataset per run; the rest follows next run
FORMAT_VERSION = 1


class RetentionArchive(UUIDPrimaryKey, Base):
    """One archive object: a batch of rows removed from the database by retention."""

    __tablename__ = "retention_archives"
    __table_args__ = (Index("ix_retention_archives_created", "created_at"),)

    dataset: Mapped[str] = mapped_column(String(48), nullable=False)
    rows: Mapped[int] = mapped_column(Integer, nullable=False)
    oldest_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    newest_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    object_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("stored_objects.id", ondelete="RESTRICT"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


# Archives are derived copies: reading one needs the permission that reads the source data
# (on top of settings.manage). Copilot conversations are private to their owner, so their
# archives need every privileged permission (Super Admin); unknown datasets fail closed.
_HIGH_TRUST = "privileged"
DATASET_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "closed_alerts": ("alerts.read",),
    "hunt_runs": ("threat_hunting.execute",),
    "audit_logs": ("audit.read",),
    "copilot_conversations": (_HIGH_TRUST,),
    "cases": ("investigation.read", "alerts.read"),
    "incidents": ("incidents.read", "alerts.read"),
    "response_actions": ("playbooks.read",),
    # operational logs (AI calls carry prompts and outputs): privileged only, the default
}


def can_download(permissions: frozenset[str], dataset: str) -> bool:
    from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES

    needed: set[str] = {"settings.manage"}
    for code in DATASET_PERMISSIONS.get(dataset, (_HIGH_TRUST,)):
        needed |= set(PRIVILEGED_PERMISSION_CODES) if code == _HIGH_TRUST else {code}
    return needed <= permissions


class ArchiveUnavailable(Exception):
    """No storage provider to archive to; retention must not delete."""


class ArchiveChanged(Exception):
    """Rows of a batch stopped matching the retention rule during upload; batch rolled back."""


def _json(v: Any) -> Any:
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, (bytes, memoryview)):
        return {"base64": base64.b64encode(bytes(v)).decode()}
    if isinstance(v, Decimal):
        return str(v)
    return str(v)


def pack(dataset: str, rows: Sequence[dict[str, Any]], criteria: dict[str, Any]) -> bytes:
    header = {
        "vexora_archive": FORMAT_VERSION,
        "dataset": dataset,
        "rows": len(rows),
        "created_at": utcnow().isoformat(),
        "criteria": criteria,
    }
    lines = [json.dumps(header, default=_json)]
    lines += [json.dumps(r, default=_json, ensure_ascii=False) for r in rows]
    return gzip.compress(("\n".join(lines) + "\n").encode(), compresslevel=6)


def unpack(blob: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    lines = gzip.decompress(blob).decode().splitlines()
    return json.loads(lines[0]), [json.loads(x) for x in lines[1:] if x]


async def provider(db: AsyncSession) -> Any:
    from vexora.integrations.storage import service as storage

    return await storage.active(db)


async def store_batch(
    db: AsyncSession,
    actor: Actor,
    dataset: str,
    rows: Sequence[dict[str, Any]],
    *,
    time_key: str,
    criteria: dict[str, Any],
) -> RetentionArchive:
    """Upload one batch; the caller deletes the rows and commits in the same transaction."""
    from vexora.integrations.storage import service as storage

    c = await provider(db)
    if c is None:
        raise ArchiveUnavailable("no storage provider is enabled and tested")
    blob = pack(dataset, rows, criteria)
    obj = await storage.put(db, actor, blob, purpose="archive", content_type="application/gzip")
    if obj.backend != "s3":  # the provider vanished between the check and the upload
        raise ArchiveUnavailable("the archive could not be sent to the storage provider")
    times = [r[time_key] for r in rows if r.get(time_key) is not None]
    a = RetentionArchive(
        id=uuid.uuid4(),
        dataset=dataset,
        rows=len(rows),
        oldest_at=min(times) if times else None,
        newest_at=max(times) if times else None,
        object_id=obj.id,
        provider=c.name,
    )
    db.add(a)
    await db.flush()
    return a


async def archive_and_delete(
    db: AsyncSession,
    actor: Actor,
    dataset: str,
    *,
    table: Any,
    where: Any,
    order: Any,
    time_key: str,
    criteria: dict[str, Any],
    pk: str = "id",
    enrich: Callable[[AsyncSession, list[dict[str, Any]]], Any] | None = None,
) -> dict[str, int]:
    """Archive then delete everything matching ``where``, batch by batch (commits each)."""
    from vexora.api.errors import Conflict
    from vexora.integrations.storage import service as storage
    from vexora.integrations.storage.models import StoredObject

    deleted = archives = 0
    size = BATCH
    for _ in range(MAX_BATCHES_PER_DATASET):
        rows = [
            dict(r)
            for r in (
                await db.execute(select(table).where(where).order_by(order).limit(size))
            ).mappings()
        ]
        if not rows:
            break
        if enrich is not None:
            await enrich(db, rows)
        try:
            a = await store_batch(db, actor, dataset, rows, time_key=time_key, criteria=criteria)
        except Conflict:  # larger than the object limit: retry with smaller batches
            await db.rollback()
            if size == 1:
                raise
            size = max(1, size // 2)
            continue
        col = table.c[pk]
        # Re-apply the predicate: a row linked as evidence, reopened or updated while the
        # batch was uploading is no longer past retention and must stay.
        res = await db.execute(delete(table).where(and_(where, col.in_([r[pk] for r in rows]))))
        if int(res.rowcount or 0) != len(rows):
            # the archive no longer matches what would be deleted: keep the rows and remove
            # the uploaded blob, whose database record is rolled back with them
            obj = await db.get(StoredObject, a.object_id)
            where_to = (obj.connector_id, obj.object_key) if obj else (None, None)
            await db.rollback()
            if not await storage.discard(db, *where_to):
                log.warning("%s: rolled-back archive blob %s left in storage", dataset, where_to[1])
            raise ArchiveChanged(
                f"{dataset}: rows changed while archiving; nothing deleted, retried next run"
            )
        await db.commit()
        deleted += len(rows)
        archives += 1
        if len(rows) < size:
            break
    return {"deleted": deleted, "archives": archives}


async def download(db: AsyncSession, archive_id: uuid.UUID) -> tuple[RetentionArchive, bytes]:
    from vexora.integrations.storage import service as storage

    a = await db.get(RetentionArchive, archive_id)
    if a is None:
        from vexora.api.errors import NotFound

        raise NotFound("Archive not found.")
    _, data = await storage.get(db, a.object_id)
    return a, data


class ArchiveDeleteFailed(Exception):
    """The blob could not be removed from the provider; the record is kept (retry later)."""


async def delete_archive(db: AsyncSession, a: RetentionArchive) -> None:
    """Remove the archive blob from its provider, then its records (caller audits + commits).

    The record stays when the provider cannot delete the blob, so an archive is never
    forgotten while its data still exists.
    """
    from vexora.integrations.storage import service as storage
    from vexora.integrations.storage.models import StoredObject

    obj = await db.get(StoredObject, a.object_id)
    if obj is not None and obj.backend == "s3":
        if not await storage.discard(db, obj.connector_id, obj.object_key):
            raise ArchiveDeleteFailed(
                "the archive could not be deleted from the storage provider; try again later"
            )
    await db.delete(a)
    await db.flush()  # the archive row references the object (ON DELETE RESTRICT)
    if obj is not None:
        await db.delete(obj)
        await db.flush()


async def expire(db: AsyncSession, actor: Actor, days: int, limit: int = 200) -> dict[str, Any]:
    """Delete archives created more than ``days`` ago (oldest first, at most ``limit``)."""
    from datetime import timedelta

    from vexora.core.audit import service as audit

    cutoff = utcnow() - timedelta(days=days)
    rows = (
        await db.scalars(
            select(RetentionArchive)
            .where(RetentionArchive.created_at < cutoff)
            .order_by(RetentionArchive.created_at)
            .limit(limit)
        )
    ).all()
    deleted: list[dict[str, Any]] = []
    failed = 0
    for a in rows:
        info = {"id": str(a.id), "dataset": a.dataset, "rows": a.rows}
        try:
            await delete_archive(db, a)
        except ArchiveDeleteFailed:
            failed += 1
            continue
        deleted.append(info)
    if deleted or failed:
        audit.record(
            db,
            category="configuration",
            action="retention.archive_expired",
            outcome="failure" if failed else "success",
            actor=actor,
            details={"older_than_days": days, "deleted": deleted[:50], "failed": failed},
        )
    await db.commit()
    return {"deleted": len(deleted), "failed": failed}
