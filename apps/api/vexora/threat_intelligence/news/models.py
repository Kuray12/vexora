"""Stored cyber news items (curated public feeds; kept 30 days)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow


class NewsItem(UUIDPrimaryKey, Base):
    __tablename__ = "news_items"
    __table_args__ = (Index("ix_news_items_published", "published_at"),)

    source: Mapped[str] = mapped_column(String(32), nullable=False)
    url_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text)
    cves: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
