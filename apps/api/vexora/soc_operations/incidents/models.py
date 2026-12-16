"""Incident management: NIST-style lifecycle, escalation, tasks."""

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

STATUSES = ("new", "acknowledged", "containment", "eradication", "recovery", "closed")
PRIORITIES = ("P1", "P2", "P3", "P4")
CATEGORIES = (
    "malware",
    "unauthorized_access",
    "account_compromise",
    "data_exfiltration",
    "denial_of_service",
    "phishing",
    "insider",
    "policy_violation",
    "vulnerability_exploitation",
    "other",
)
RESOLUTIONS = ("resolved", "false_positive", "duplicate", "accepted_risk")
ESCALATION_LEVELS = ("L1", "L2", "L3/IR", "Management")


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN ({','.join(repr(v) for v in values)})"


class Incident(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(_in("status", STATUSES), name="status_valid"),
        CheckConstraint(_in("priority", PRIORITIES), name="priority_valid"),
        CheckConstraint(_in("category", CATEGORIES), name="category_valid"),
        CheckConstraint(
            _in("severity", ("critical", "high", "medium", "low", "informational")),
            name="severity_valid",
        ),
        CheckConstraint(
            f"resolution IS NULL OR {_in('resolution', RESOLUTIONS)}", name="resolution_valid"
        ),
        CheckConstraint("escalation_level BETWEEN 0 AND 3", name="escalation_range"),
        Index("ix_incidents_status", "status", "updated_at"),
    )

    number: Mapped[int] = mapped_column(Integer, Identity(start=1), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    priority: Mapped[str] = mapped_column(String(2), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="other")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="new")
    resolution: Mapped[str | None] = mapped_column(String(16))
    lessons_learned: Mapped[str | None] = mapped_column(Text)
    escalation_level: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    # Lifecycle timestamps (first time each stage was reached) for MTTA/MTTC/MTTR.
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    contained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # SLA due times (vexora.soc_operations.sla); NULL = not tracked (SLA off at creation).
    sla_ack_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sla_contain_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sla_close_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sla_notified: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class IncidentLink(Base):
    """Investigations and alerts that belong to an incident."""

    __tablename__ = "incident_links"
    __table_args__ = (
        CheckConstraint("kind IN ('investigation','alert')", name="kind_valid"),
        Index("ix_incident_links_ref", "kind", "ref_id"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)
    ref_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    added_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )


class IncidentTask(UUIDPrimaryKey, Base):
    __tablename__ = "incident_tasks"
    __table_args__ = (
        CheckConstraint("status IN ('open','done','cancelled')", name="status_valid"),
        CheckConstraint(
            "phase IN ('containment','eradication','recovery','other')", name="phase_valid"
        ),
        Index("ix_incident_tasks_incident", "incident_id", "created_at"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    phase: Mapped[str] = mapped_column(String(16), nullable=False, default="containment")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    done_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )


class IncidentEntry(UUIDPrimaryKey, Base):
    """Append-only activity log."""

    __tablename__ = "incident_entries"
    __table_args__ = (Index("ix_incident_entries_incident", "incident_id", "created_at"),)

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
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


class IncidentEvidence(UUIDPrimaryKey, Base):
    """An evidence file attached to an incident (immutable; every download is audited)."""

    __tablename__ = "incident_evidence"
    __table_args__ = (Index("ix_incident_evidence_incident", "incident_id", "created_at"),)

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False
    )
    object_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("stored_objects.id", ondelete="RESTRICT"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    uploaded_by_label: Mapped[str] = mapped_column(String(320), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
