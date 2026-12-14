"""Monitored brands and the lookalike domains found for them."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow


class BrandMonitor(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "brand_monitors"

    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    domains: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    keywords: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_scan: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    last_ct_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ct: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class BrandLookalike(UUIDPrimaryKey, Base):
    __tablename__ = "brand_lookalikes"
    __table_args__ = (
        UniqueConstraint("monitor_id", "domain"),
        Index("ix_brand_lookalikes_due", "next_check_at"),
        Index("ix_brand_lookalikes_monitor_risk", "monitor_id", "risk"),
    )

    monitor_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("brand_monitors.id", ondelete="CASCADE"), nullable=False
    )
    domain: Mapped[str] = mapped_column(String(253), nullable=False)  # ASCII (punycode)
    display: Mapped[str | None] = mapped_column(String(253))  # Unicode form of an IDN
    technique: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)  # permutation | ct | manual
    imitates: Mapped[str] = mapped_column(String(253), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_check_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    # DNS
    registered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    a_records: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    mx_records: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    ns_records: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    # web
    web_state: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    http_status: Mapped[int | None] = mapped_column(Integer)
    http_url: Mapped[str | None] = mapped_column(String(1000))
    http_error: Mapped[str | None] = mapped_column(String(200))
    final_url: Mapped[str | None] = mapped_column(String(1000))
    title: Mapped[str | None] = mapped_column(String(300))
    # registration (RDAP, WHOIS fallback)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    registrar: Mapped[str | None] = mapped_column(String(200))
    registration_source: Mapped[str | None] = mapped_column(String(16))
    registration_error: Mapped[str | None] = mapped_column(String(200))
    registration_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cert_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # assessment
    risk: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_level: Mapped[str] = mapped_column(String(10), nullable=False, default="low")
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    history: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
