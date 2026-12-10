"""Detection rules (Sigma) with a reviewed lifecycle. Nothing here is deployed to a SIEM."""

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
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, UUIDPrimaryKey, utcnow

RULE_STATUSES = ("draft", "review", "approved", "deprecated")


class DetectionRule(UUIDPrimaryKey, Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        CheckConstraint(
            "status in ('draft','review','approved','deprecated')", name="ck_detection_rules_status"
        ),
        Index("ix_detection_rules_status", "status"),
    )

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="sigma")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    rule_uid: Mapped[str | None] = mapped_column(String(64))
    level: Mapped[str | None] = mapped_column(String(16))
    logsource: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    techniques: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    validation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")  # manual|ai
    origin_alert_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    ai_invocation_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    ai_notes: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)
    last_backtest: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Fixtures: [{"name", "expect": "match"|"no_match", "event": {...}}]
    tests: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    # Scheduled execution against the SIEM (approved rules only).
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class DetectionRuleVersion(UUIDPrimaryKey, Base):
    """Every content change and status transition (the rule's approval history)."""

    __tablename__ = "detection_rule_versions"
    __table_args__ = (Index("ix_detection_rule_versions_rule", "rule_id", "changed_at"),)

    rule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    changed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class SigmaLibraryRule(UUIDPrimaryKey, Base):
    """A rule from a bundled Sigma library (SigmaHQ or ThreatDefence agentic). Content is
    read-only; users enable/disable it."""

    __tablename__ = "sigma_library_rules"
    __table_args__ = (
        UniqueConstraint("sigma_id", name="uq_sigma_library_rules_sigma_id"),
        Index("ix_sigma_library_rules_enabled", "enabled"),
        Index("ix_sigma_library_rules_source", "source"),
    )

    # library.SOURCES key: sigmahq | agentic
    source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="sigmahq", server_default="sigmahq"
    )

    sigma_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    path: Mapped[str] = mapped_column(String(400), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    upstream_status: Mapped[str | None] = mapped_column(String(16))  # stable/test/experimental
    level: Mapped[str | None] = mapped_column(String(16))
    logsource: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    techniques: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    author: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    falsepositives: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    references: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    rule_date: Mapped[str | None] = mapped_column(String(16))
    rule_modified: Mapped[str | None] = mapped_column(String(16))
    release: Mapped[str] = mapped_column(String(32), nullable=False)
    # per SIEM vendor: {"wazuh": {"ok": bool, "needs": "windows"|..., "reason": str|None}, ...}
    support: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    compiled: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    removed_upstream: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class DetectionRun(Base):
    """Scheduled execution state of one rule on one SIEM connector."""

    __tablename__ = "detection_runs"

    rule_kind: Mapped[str] = mapped_column(String(8), primary_key=True)  # library | custom
    rule_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    last_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(16))  # ok | error | noisy
    last_error: Mapped[str | None] = mapped_column(Text)
    last_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    consecutive_errors: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hits_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DetectionHit(UUIDPrimaryKey, Base):
    """One event matched by a rule. Keeps the rule author (DRL 1.1 attribution)."""

    __tablename__ = "detection_hits"
    __table_args__ = (
        UniqueConstraint(
            "rule_kind", "rule_id", "connector_id", "source_ref", name="uq_detection_hits_event"
        ),
        Index("ix_detection_hits_alert", "alert_id"),
        Index("ix_detection_hits_rule", "rule_kind", "rule_id", "created_at"),
    )

    rule_kind: Mapped[str] = mapped_column(String(8), nullable=False)
    rule_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    rule_title: Mapped[str] = mapped_column(String(300), nullable=False)
    rule_author: Mapped[str | None] = mapped_column(String(500))
    rule_level: Mapped[str | None] = mapped_column(String(16))
    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    source_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_alert: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class AnalyticRule(UUIDPrimaryKey, Base):
    """VEXORA analytic (correlation / anomaly) over normalised event classes, any SIEM."""

    __tablename__ = "analytic_rules"
    __table_args__ = (UniqueConstraint("key", name="uq_analytic_rules_key"),)

    key: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    techniques: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)  # tuned
    guidance: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    false_positives: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    pack_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )


class AnalyticBaseline(Base):
    """Learned state for anomaly analytics: seen value pairs, or hourly counts per group."""

    __tablename__ = "analytic_baselines"
    __table_args__ = (Index("ix_analytic_baselines_rule", "rule_id", "connector_id", "kind"),)

    rule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analytic_rules.id", ondelete="CASCADE"), primary_key=True
    )
    connector_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)  # pair | hour | meta
    key: Mapped[str] = mapped_column(String(600), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class TuningSuggestion(UUIDPrimaryKey, Base):
    """A noise-tuning recommendation found by a VEXORA noise analytic over VEXORA's own alerts.

    Never applied automatically: an analyst applies it (creates a triage pattern) or dismisses
    it. A dismissed or applied suggestion is not reopened by later scans.
    """

    __tablename__ = "tuning_suggestions"
    __table_args__ = (
        UniqueConstraint("key", name="uq_tuning_suggestions_key"),
        Index("ix_tuning_suggestions_status", "status"),
    )

    analytic_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analytic_rules.id", ondelete="CASCADE"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(600), nullable=False)  # analytic|rule_id|asset
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(64))
    asset: Mapped[str | None] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(16), nullable=False)  # pattern | review
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    proposal: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    pattern_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
