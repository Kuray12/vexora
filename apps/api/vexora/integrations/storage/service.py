"""Object storage: one active S3-compatible provider, or the database when none is set.

Bytes sent to a provider are encrypted first with AES-256-GCM (key derived from the
platform secret, object ID bound as associated data), and every read verifies the
plaintext SHA-256 recorded at write time.
"""

from __future__ import annotations

import base64
import hashlib
import os
import uuid
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import undefer

from vexora.api.context import Actor
from vexora.api.errors import AppError, Conflict
from vexora.config import get_settings
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector
from vexora.integrations.storage.models import StoredObject

MAX_BYTES = 50 * 1024 * 1024
_V1 = b"VXO1"


class StorageError(AppError):
    status_code = 502
    code = "storage_error"


def _derive(master: bytes) -> AESGCM:
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=b"vexora-objects-v1", info=b"object-storage"
    ).derive(master)
    return AESGCM(key)


@lru_cache
def _ring() -> tuple[AESGCM, ...]:
    return tuple(_derive(m) for m in get_settings().secret_keyring())


def _aead() -> AESGCM:
    return _ring()[0]


def seal(object_id: uuid.UUID, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return _V1 + nonce + _aead().encrypt(nonce, data, object_id.bytes)


def unseal(object_id: uuid.UUID, blob: bytes) -> bytes:
    if blob[:4] != _V1:
        raise StorageError("stored object has an unknown format")
    for i, aead in enumerate(_ring()):
        try:
            data = aead.decrypt(blob[4:16], blob[16:], object_id.bytes)
            return data
        except InvalidTag:
            if i == len(_ring()) - 1:
                break
    raise StorageError("stored object failed authentication (tampered or wrong key)")


def sealed_with_current(object_id: uuid.UUID, blob: bytes) -> bool:
    try:
        _ring()[0].decrypt(blob[4:16], blob[16:], object_id.bytes)
        return True
    except InvalidTag:
        return False


async def active(db: AsyncSession) -> Connector | None:
    rows = (
        await db.scalars(
            select(Connector)
            .where(Connector.kind == "storage", Connector.enabled.is_(True))
            .order_by(Connector.created_at)
        )
    ).all()
    ok = [c for c in rows if (c.last_test_result or {}).get("ok")]
    return ok[0] if ok else None


def _build(c: Connector, **kw: Any) -> Any:
    from vexora.integrations.connectors import service as isvc

    return isvc.build_adapter(c, **kw)


async def put(
    db: AsyncSession,
    actor: Actor,
    data: bytes,
    *,
    purpose: str,
    content_type: str = "application/octet-stream",
) -> StoredObject:
    """Store bytes; the caller commits (the row is flushed)."""
    if len(data) > MAX_BYTES:
        raise Conflict(f"Object larger than {MAX_BYTES // (1024 * 1024)} MB.", code="too_large")
    oid = uuid.uuid4()
    obj = StoredObject(
        id=oid,
        purpose=purpose,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        content_type=content_type[:128],
        created_by_label=actor.label,
    )
    c = await active(db)
    if c is None:
        obj.backend, obj.data, obj.encrypted = "database", data, False
    else:
        store = _build(c)
        key = store.key(f"{purpose}/{oid.hex[:2]}/{oid}")
        try:
            await store.put(key, seal(oid, data))
        except ConnectorError as exc:
            raise StorageError(f"Could not store the object in {c.name}: {exc}") from exc
        finally:
            await store.aclose()
        obj.backend, obj.connector_id, obj.object_key, obj.encrypted = "s3", c.id, key, True
    db.add(obj)
    await db.flush()
    return obj


async def get(db: AsyncSession, object_id: uuid.UUID) -> tuple[StoredObject, bytes]:
    obj = await db.scalar(
        select(StoredObject).where(StoredObject.id == object_id).options(undefer(StoredObject.data))
    )
    if obj is None:
        raise StorageError("stored object not found")
    if obj.backend == "database":
        data = obj.data or b""
    else:
        c = await db.get(Connector, obj.connector_id) if obj.connector_id else None
        if c is None:
            raise StorageError("the storage provider of this object no longer exists")
        store = _build(c)
        try:
            blob = await store.get(obj.object_key or "")
        except ConnectorError as exc:
            raise StorageError(f"Could not read the object from {c.name}: {exc}") from exc
        finally:
            await store.aclose()
        data = unseal(obj.id, blob)
    if hashlib.sha256(data).hexdigest() != obj.sha256:
        raise StorageError("integrity check failed: the object does not match its recorded SHA-256")
    return obj, data


async def discard(db: AsyncSession, connector_id: uuid.UUID | None, key: str | None) -> bool:
    """Best-effort removal of an uploaded blob whose database row was rolled back."""
    c = await db.get(Connector, connector_id) if connector_id else None
    if c is None or not key:
        return False
    store = _build(c)
    try:
        await store.delete(key)
        return True
    except Exception:  # the provider is unreachable: leave the orphan, never fail the caller
        return False
    finally:
        await store.aclose()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
