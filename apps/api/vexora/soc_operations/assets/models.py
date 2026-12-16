"""Asset inventory: the hosts the SOC protects, with business context.

Discovery fills the technical fields (host name, IPs, OS, sources, last seen); people fill
the business context (criticality, environment, owner, business unit). Discovery never
overwrites what a person set.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, Timestamps, UUIDPrimaryKey

CRITICALITIES = ("critical", "high", "medium", "low")
ENVIRONMENTS = ("production", "staging", "development", "test", "other")


class Asset(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(
            "criticality IS NULL OR criticality IN ('critical','high','medium','low')",
            name="criticality_valid",
        ),
        CheckConstraint(
            "environment IS NULL OR environment IN "
            "('production','staging','development','test','other')",
            name="environment_valid",
        ),
        Index("ix_assets_short_name", "short_name"),
        Index("ix_assets_ips", "ips", postgresql_using="gin"),
        Index("ix_assets_last_seen", "last_seen_at"),
    )

    # Lower-case host name as reported (may be an FQDN); unique identity of the asset.
    hostname: Mapped[str] = mapped_column(String(253), unique=True, nullable=False)
    # First label of the host name, so "web-01" matches "web-01.corp.local".
    short_name: Mapped[str] = mapped_column(String(253), nullable=False)
    ips: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    os: Mapped[str | None] = mapped_column(String(200))
    criticality: Mapped[str | None] = mapped_column(String(16))  # NULL = not rated yet
    environment: Mapped[str | None] = mapped_column(String(16))
    owner: Mapped[str | None] = mapped_column(String(200))
    business_unit: Mapped[str | None] = mapped_column(String(200))
    location: Mapped[str | None] = mapped_column(String(200))
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    notes: Mapped[str | None] = mapped_column(Text)
    # source key ("alerts", "velociraptor:<connector name>", "manual", "import") → ISO time
    sources: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
