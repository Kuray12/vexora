"""VirusTotal lookups of observables seen in alerts

Revision ID: e7b2c4d9a1f6
Revises: d4a9b3e7f2c5
Create Date: 2026-12-14 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "e7b2c4d9a1f6"
down_revision: str | None = "d4a9b3e7f2c5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "vt_reports",
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("key", sa.String(length=1024), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("found", sa.Boolean(), nullable=False),
        sa.Column("malicious", sa.Integer(), nullable=True),
        sa.Column("suspicious", sa.Integer(), nullable=True),
        sa.Column("harmless", sa.Integer(), nullable=True),
        sa.Column("undetected", sa.Integer(), nullable=True),
        sa.Column("reputation", sa.Integer(), nullable=True),
        sa.Column("label", sa.String(length=255), nullable=True),
        sa.Column("tags", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("country", sa.String(length=8), nullable=True),
        sa.Column("owner", sa.String(length=255), nullable=True),
        sa.Column("last_analysis_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["connector_id"],
            ["connectors.id"],
            name=op.f("fk_vt_reports_connector_id_connectors"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("connector_id", "type", "key", name=op.f("pk_vt_reports")),
    )
    op.create_index("ix_vt_reports_lookup", "vt_reports", ["type", "key"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_vt_reports_lookup", table_name="vt_reports")
    op.drop_table("vt_reports")
