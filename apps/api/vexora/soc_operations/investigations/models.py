"""Investigations: analyst workspace around a set of alerts.

Entries form an append-only activity log (notes, status changes, AI results,
copilot Q&A). AI work is queued in ``investigation_analyses`` and executed by
the worker, never inside an HTTP request.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow

STATUSES = ("open", "in_progress", "concluded", "closed")
VERDICTS = ("true_positive", "false_positive", "benign", "inconclusive")
ENTRY_KINDS = (
    "created",
    "note",
    "status_change",
    "assignment",
    "alert_added",
    "alert_removed",
    "ai_analysis",
    "copilot_question",
    "copilot_answer",
    "conclusion",
)


class Investigation(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open','in_progress','concluded','closed')", name="status_valid"
        ),
        CheckConstraint(
            "verdict IS NULL OR "
            "verdict IN ('true_positive','false_positive','benign','inconclusive')",
            name="verdict_valid",
        ),
        CheckConstraint(
            "severity IN ('critical','high','medium','low','informational')", name="severity_valid"
        ),
        Index("ix_investigations_status", "status", "updated_at"),
    )

    number: Mapped[int] = mapped_column(Integer, Identity(start=1), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    verdict: Mapped[str | None] = mapped_column(String(16))
    # how the case was opened: manual (analyst), ai (triage / AI investigation), analyst (alert
    # set to investigating)
    # who set the verdict: "analyst", or "ai" (concluded automatically, awaiting confirmation)
    verdict_source: Mapped[str | None] = mapped_column(String(8))
    origin: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", server_default="manual"
    )
    conclusion: Mapped[str | None] = mapped_column(Text)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    concluded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # SLA: due time of the verdict (vexora.soc_operations.sla); NULL = not tracked.
    sla_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sla_notified: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class InvestigationAlert(Base):
    __tablename__ = "investigation_alerts"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    added_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )


class InvestigationEntry(UUIDPrimaryKey, Base):
    __tablename__ = "investigation_entries"
    __table_args__ = (Index("ix_investigation_entries_inv", "investigation_id", "created_at"),)

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    body: Mapped[str | None] = mapped_column(Text)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class InvestigationAnalysis(UUIDPrimaryKey, Base):
    """Queued AI work: a full analysis or one copilot question."""

    __tablename__ = "investigation_analyses"
    __table_args__ = (
        CheckConstraint("kind IN ('analysis','copilot')", name="kind_valid"),
        CheckConstraint("status IN ('queued','running','succeeded','failed')", name="status_valid"),
        Index("ix_investigation_analyses_queue", "status", "created_at"),
        Index("ix_investigation_analyses_inv", "investigation_id", "created_at"),
    )

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    question: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    invocation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ai_invocations.id", ondelete="SET NULL")
    )
    output: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
