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
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from vexora.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow

PROVIDER_KINDS = ("ollama", "anthropic", "openai_compatible")


class AIProvider(UUIDPrimaryKey, Timestamps, Base):
    """A model endpoint behind the gateway. The API key lives only in ``api_key_encrypted``."""

    __tablename__ = "ai_providers"
    __table_args__ = (
        CheckConstraint("kind IN ('ollama','anthropic','openai_compatible')", name="kind_valid"),
        CheckConstraint("max_calls_per_hour BETWEEN 1 AND 10000", name="rate_range"),
        CheckConstraint("max_output_tokens BETWEEN 256 AND 64000", name="tokens_range"),
        CheckConstraint("timeout_seconds BETWEEN 5 AND 600", name="timeout_range"),
        # Several providers may be enabled; at most one is the default.
        Index(
            "uq_ai_providers_default",
            "is_default",
            unique=True,
            postgresql_where=text("is_default"),
        ),
    )

    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    base_url: Mapped[str] = mapped_column(String(300), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    api_key_encrypted: Mapped[str | None] = mapped_column(Text)
    api_key_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # the provider used for every task that is not routed elsewhere (one at most)
    is_default: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Outbound-data policy: replace entity values with placeholders before sending.
    pseudonymize: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_calls_per_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=200)
    max_output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=4000)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )


class AIInvocation(UUIDPrimaryKey, Base):
    """One gateway call. Stores the validated output and metadata, never the API key."""

    __tablename__ = "ai_invocations"
    __table_args__ = (
        Index("ix_ai_invocations_created", "created_at"),
        Index("ix_ai_invocations_run", "run_id"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), default=utcnow
    )
    provider_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ai_providers.id", ondelete="SET NULL")
    )
    provider_name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    task: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orchestration_runs.id", ondelete="SET NULL")
    )
    step_seq: Mapped[int | None] = mapped_column(Integer)
    # succeeded | invalid_output | refused | error
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    # of input_tokens: served from the provider's prompt cache / written to it
    cached_tokens: Mapped[int | None] = mapped_column(Integer)
    cache_write_tokens: Mapped[int | None] = mapped_column(Integer)
    # the user the call was made for (None: automation such as alert triage)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_chars: Mapped[int] = mapped_column(Integer, nullable=False)
    pseudonymized: Mapped[bool] = mapped_column(Boolean, nullable=False)
    entities_masked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
