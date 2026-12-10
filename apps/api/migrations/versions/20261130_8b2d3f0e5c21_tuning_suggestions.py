"""tuning suggestions

Revision ID: 8b2d3f0e5c21
Revises: 7a1c2e9d4b10
Create Date: 2026-11-30 16:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8b2d3f0e5c21"
down_revision: str | None = "7a1c2e9d4b10"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tuning_suggestions",
        sa.Column("analytic_id", sa.UUID(), nullable=False),
        sa.Column("key", sa.String(length=600), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=True),
        sa.Column("asset", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("proposal", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("pattern_id", sa.UUID(), nullable=True),
        sa.Column("decided_by_id", sa.UUID(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["analytic_id"],
            ["analytic_rules.id"],
            name=op.f("fk_tuning_suggestions_analytic_id_analytic_rules"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_id"],
            ["users.id"],
            name=op.f("fk_tuning_suggestions_decided_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tuning_suggestions")),
        sa.UniqueConstraint("key", name="uq_tuning_suggestions_key"),
    )
    op.create_index("ix_tuning_suggestions_status", "tuning_suggestions", ["status"])


def downgrade() -> None:
    op.drop_index("ix_tuning_suggestions_status", table_name="tuning_suggestions")
    op.drop_table("tuning_suggestions")
