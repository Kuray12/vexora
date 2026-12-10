"""Canonical security alert (VEXORA schema, OCSF-inspired).

Source identifiers, the original timestamp string and source severity are
preserved verbatim. The raw source document is kept (bounded size) as
evidence. Bulk raw logs are NOT stored here.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow

SEVERITIES = ("critical", "high", "medium", "low", "informational")
# Analyst workflow. "triaged" is also set automatically when triage completes.
STATUSES = ("new", "investigating", "triaged", "resolved", "false_positive")
UNRESOLVED = ("new", "investigating", "triaged")
CLOSED = ("resolved", "false_positive")


class Alert(UUIDPrimaryKey, Base):
    __tablename__ = "alerts"
    __table_args__ = (
        # Duplicate prevention: one row per source document per connector.
        UniqueConstraint("connector_id", "source_event_id", name="uq_alerts_source_event"),
        Index("ix_alerts_event_time", "event_time"),
        Index("ix_alerts_severity_time", "severity", "event_time"),
        Index("ix_alerts_rule", "rule_id"),
        Index("ix_alerts_asset", "asset"),
        Index("ix_alerts_status", "status"),
        CheckConstraint(
            "status IN ('new','investigating','triaged','resolved','false_positive')",
            name="status_valid",
        ),
    )

    connector_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="SET NULL")
    )
    source_vendor: Mapped[str] = mapped_column(String(32), nullable=False)
    source_product: Mapped[str] = mapped_column(String(64), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(256), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(512), nullable=False)  # e.g. index/_id
    source_alert_id: Mapped[str | None] = mapped_column(String(128))
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_time_raw: Mapped[str | None] = mapped_column(String(64))
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    source_severity: Mapped[str] = mapped_column(String(32), nullable=False)  # e.g. "level 10"
    source_level: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(64))
    rule_groups: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    signals: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    mitre_tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    entities: Mapped[list[dict[str, str]]] = mapped_column(JSONB, nullable=False, default=list)
    asset: Mapped[str | None] = mapped_column(String(255))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    raw_truncated: Mapped[bool] = mapped_column(nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="new")
    orchestration_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orchestration_runs.id", ondelete="SET NULL")
    )
    orchestration_note: Mapped[str | None] = mapped_column(Text)
    status_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    status_reason: Mapped[str | None] = mapped_column(Text)  # analyst note or automatic reason
    # Pipeline stage that decided what happened to the alert at ingest:
    # fp_pattern | tp_pattern | below_threshold | orchestrated | run_limit (None: other source)
    triage_method: Mapped[str | None] = mapped_column(String(24))
    triage_pattern_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # explainable 0-100 risk pre-score computed at ingest (see soc_operations/triage/prescore)
    prescore: Mapped[int | None] = mapped_column(Integer)
    prescore_reasons: Mapped[list[str] | None] = mapped_column(JSONB)
