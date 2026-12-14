"""Vulnerability findings reported by the SIEM's own scanner (e.g. Wazuh vulnerability detector).

One row per (source, asset, CVE, package, version). ``status`` is ``active``
while the finding is present in the source's latest state and becomes
``resolved`` when a later full read no longer contains it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey


class VulnerabilityFinding(UUIDPrimaryKey, Base):
    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        UniqueConstraint(
            "connector_id",
            "asset",
            "cve",
            "package_name",
            "package_version",
            name="uq_vulnerability_findings_identity",
        ),
        Index("ix_vulnerability_findings_cve", "cve"),
        Index("ix_vulnerability_findings_asset", "asset", "status"),
    )

    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    asset: Mapped[str] = mapped_column(String(255), nullable=False)
    agent_id: Mapped[str | None] = mapped_column(String(64))
    os: Mapped[str | None] = mapped_column(String(255))
    cve: Mapped[str] = mapped_column(String(32), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    package_version: Mapped[str] = mapped_column(String(128), nullable=False)
    package_type: Mapped[str | None] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # VEXORA scale
    source_severity: Mapped[str | None] = mapped_column(String(32))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_version: Mapped[str | None] = mapped_column(String(16))
    description: Mapped[str | None] = mapped_column(Text)
    reference: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_ref: Mapped[str | None] = mapped_column(String(512))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
