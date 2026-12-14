from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import INET, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, utcnow


class BlocklistEntry(Base):
    """One address published in a connector's blocklist feed."""

    __tablename__ = "blocklist_entries"
    __table_args__ = (
        UniqueConstraint("connector_id", "value", name="uq_blocklist_entries_value"),
        Index("ix_blocklist_entries_connector", "connector_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    value: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class BlocklistFeed(Base):
    """Feed credentials and pull statistics, one row per connector.

    Kept out of ``connectors.cursor`` on purpose: the connector's sync job rewrites the cursor
    and must never overwrite a freshly rotated token.
    """

    __tablename__ = "blocklist_feeds"

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    token_sha256: Mapped[str | None] = mapped_column(String(64))
    token_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_pull_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_pull_ip: Mapped[str | None] = mapped_column(INET)
    pulls: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
