"""Entity registry and alert↔entity links.

Entities come only from structured fields of ingested alerts (never from
free text or AI output). ``key`` is the normalised value used for matching;
``value`` keeps the first spelling seen.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey

ENTITY_TYPES = ("host", "user", "ip", "domain", "url", "process", "file_hash")


class Entity(UUIDPrimaryKey, Base):
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("type", "key", name="uq_entities_type_key"),
        Index("ix_entities_last_seen", "last_seen"),
    )

    type: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str] = mapped_column(String(512), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AlertEntity(Base):
    __tablename__ = "alert_entities"
    __table_args__ = (Index("ix_alert_entities_entity", "entity_id", "event_time"),)

    alert_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    # Denormalised alert time so per-entity time windows need no join.
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
