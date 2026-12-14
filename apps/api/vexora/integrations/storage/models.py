"""Stored objects (evidence, reports): metadata in PostgreSQL, bytes in the active store."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow


class StoredObject(UUIDPrimaryKey, Base):
    """One immutable object. ``backend``: database (bytes here) or s3 (bytes in a bucket).

    ``sha256`` is the hash of the plaintext and is checked on every read. Objects in a
    bucket are encrypted by VEXORA before upload (AES-256-GCM), so the provider only
    ever holds ciphertext.
    """

    __tablename__ = "stored_objects"
    __table_args__ = (Index("ix_stored_objects_purpose", "purpose", "created_at"),)

    purpose: Mapped[str] = mapped_column(String(24), nullable=False)  # evidence | report
    backend: Mapped[str] = mapped_column(String(16), nullable=False)  # database | s3
    connector_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="RESTRICT")
    )
    object_key: Mapped[str | None] = mapped_column(String(512))
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    encrypted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    data: Mapped[bytes | None] = deferred(mapped_column(LargeBinary))
    created_by_label: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
