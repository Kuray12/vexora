"""Response actions (approval-bound) and playbooks."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow

ACTIVE = ("requested", "approved", "executing")


def _user_fk() -> Any:
    return mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))


class ResponseAction(UUIDPrimaryKey, Base):
    """One action on one connector and target.

    requested → approved → executing → succeeded | failed; or rejected / cancelled.
    The approval is bound to ``plan_sha256``: execution re-plans and refuses on a change.
    """

    __tablename__ = "response_actions"
    __table_args__ = (
        Index("ix_response_actions_status", "status", "created_at"),
        Index("ix_response_actions_alert", "alert_id"),
        # one open request per (capability, connector, target)
        Index(
            "uq_response_actions_open",
            "dedupe_key",
            unique=True,
            postgresql_where=text("status IN ('requested','approved','executing')"),
        ),
    )

    capability: Mapped[str] = mapped_column(String(48), nullable=False)
    connector_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="SET NULL")
    )
    connector_name: Mapped[str] = mapped_column(String(120), nullable=False)
    vendor: Mapped[str] = mapped_column(String(32), nullable=False)
    target_type: Mapped[str] = mapped_column(String(24), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    plan: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    plan_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="requested")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    playbook_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("playbook_runs.id", ondelete="SET NULL")
    )
    requested_by_id: Mapped[uuid.UUID | None] = _user_fk()
    requested_by_label: Mapped[str] = mapped_column(String(200), nullable=False)
    reviewed_by_id: Mapped[uuid.UUID | None] = _user_fk()
    reviewed_by_label: Mapped[str | None] = mapped_column(String(200))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)
    executed_by_id: Mapped[uuid.UUID | None] = _user_fk()
    executed_by_label: Mapped[str | None] = mapped_column(String(200))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    reverses_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("response_actions.id", ondelete="SET NULL")
    )
    reversed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("response_actions.id", ondelete="SET NULL")
    )
    # Automatic reversal (e.g. block for 24 h) where the device cannot expire it itself.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class Playbook(UUIDPrimaryKey, Base):
    """A versioned, declarative playbook (built-in or custom). Disabled until enabled."""

    __tablename__ = "playbooks"

    key: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)  # builtin | custom
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled_by_id: Mapped[uuid.UUID | None] = _user_fk()
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # newest alert ingestion time already considered by automatic runs
    auto_cursor: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class PlaybookRun(UUIDPrimaryKey, Base):
    __tablename__ = "playbook_runs"
    __table_args__ = (
        Index("ix_playbook_runs_created", "created_at"),
        # an alert triggers each playbook automatically at most once
        Index(
            "uq_playbook_runs_auto",
            "playbook_id",
            "alert_id",
            unique=True,
            postgresql_where=text("trigger = 'auto'"),
        ),
    )

    playbook_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False
    )
    playbook_key: Mapped[str] = mapped_column(String(100), nullable=False)
    playbook_version: Mapped[str] = mapped_column(String(32), nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    trigger: Mapped[str] = mapped_column(String(16), nullable=False)  # auto | manual
    started_by_id: Mapped[uuid.UUID | None] = _user_fk()
    started_by_label: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # completed | failed
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    summary: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
