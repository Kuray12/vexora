"""Durable orchestration state.

Everything the Orchestrator decides or executes is persisted here, so a worker
or API restart never loses an investigation: steps are leased, and an expired
lease makes the step reclaimable.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vexora.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow

RUN_STATUSES = (
    "running",
    "paused",
    "completed",
    "blocked",
    "failed",
    "cancelled",
    "rejected",
)
STEP_STATUSES = (
    "pending",
    "queued",
    "running",
    "succeeded",
    "failed",
    "blocked",
    "skipped",
    "cancelled",
)
TERMINAL_STEP = {"succeeded", "failed", "blocked", "skipped", "cancelled"}
TERMINAL_RUN = {"completed", "blocked", "failed", "cancelled", "rejected"}


class AgentDefinition(Base):
    """Code-defined agent (see agents.py); admin-tunable fields are kept on sync."""

    __tablename__ = "agent_definitions"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    spec: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    # Admin-tunable
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )

    __table_args__ = (
        CheckConstraint("timeout_seconds BETWEEN 5 AND 3600", name="timeout_range"),
        CheckConstraint("max_attempts BETWEEN 1 AND 5", name="attempts_range"),
    )


class OrchestrationRun(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "orchestration_runs"
    __table_args__ = (
        Index("ix_orchestration_runs_status_created", "status", "created_at"),
        CheckConstraint(f"status IN {RUN_STATUSES}", name="status_valid"),
    )

    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False)  # manual|event|schedule
    trigger: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), unique=True)
    event_class: Mapped[str] = mapped_column(String(64), nullable=False)
    priority: Mapped[str] = mapped_column(String(4), nullable=False)  # P1..P4
    priority_score: Mapped[int] = mapped_column(Integer, nullable=False)
    classification: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    status_reason: Mapped[str | None] = mapped_column(Text)
    escalated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    escalation_reason: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    steps: Mapped[list[OrchestrationStep]] = relationship(
        back_populates="run", order_by="OrchestrationStep.seq", lazy="selectin"
    )


class OrchestrationStep(UUIDPrimaryKey, Base):
    __tablename__ = "orchestration_steps"
    __table_args__ = (
        UniqueConstraint("run_id", "seq", name="uq_orchestration_steps_run_seq"),
        Index("ix_orchestration_steps_claim", "status", "next_attempt_at"),
        Index("ix_orchestration_steps_agent", "agent_key", "finished_at"),
        CheckConstraint(f"status IN {STEP_STATUSES}", name="status_valid"),
    )

    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orchestration_runs.id", ondelete="CASCADE"), nullable=False
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_key: Mapped[str] = mapped_column(
        String(64), ForeignKey("agent_definitions.key", ondelete="RESTRICT"), nullable=False
    )
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    depends_on: Mapped[list[int]] = mapped_column(JSONB, nullable=False, default=list)
    conditions: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    require_success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    status_reason: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    input: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    output: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_owner: Mapped[str | None] = mapped_column(String(128))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    run: Mapped[OrchestrationRun] = relationship(back_populates="steps", lazy="joined")


class OrchestrationEvent(UUIDPrimaryKey, Base):
    """Decision log: why the Orchestrator did what it did (append-only by convention)."""

    __tablename__ = "orchestration_events"
    __table_args__ = (Index("ix_orchestration_events_run", "run_id", "occurred_at"),)

    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orchestration_runs.id", ondelete="CASCADE"), nullable=False
    )
    step_seq: Mapped[int | None] = mapped_column(Integer)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"

    worker_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    active_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ScheduledOperation(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "scheduled_operations"
    __table_args__ = (Index("ix_scheduled_operations_due", "enabled", "next_run_at"),)

    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    cron: Mapped[str] = mapped_column(String(120), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )


class ScheduledOperationExecution(UUIDPrimaryKey, Base):
    __tablename__ = "scheduled_operation_executions"
    __table_args__ = (
        # Database-enforced duplicate prevention across any number of workers.
        UniqueConstraint("schedule_id", "scheduled_for", name="uq_schedule_exec_slot"),
        Index("ix_schedule_exec_schedule", "schedule_id", "scheduled_for"),
    )

    schedule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scheduled_operations.id", ondelete="CASCADE"),
        nullable=False,
    )
    scheduled_for: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    triggered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # triggered|skipped_overlap
    reason: Mapped[str | None] = mapped_column(Text)
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orchestration_runs.id", ondelete="SET NULL")
    )
    manual: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
