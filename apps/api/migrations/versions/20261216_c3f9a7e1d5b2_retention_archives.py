"""Retention archives: data past its retention period sent to the storage provider

Revision ID: c3f9a7e1d5b2
Revises: b6d2e8a4c1f7
Create Date: 2026-12-16 10:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c3f9a7e1d5b2"
down_revision: str | None = "b6d2e8a4c1f7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "retention_archives",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("dataset", sa.String(length=48), nullable=False),
        sa.Column("rows", sa.Integer(), nullable=False),
        sa.Column("oldest_at", TS, nullable=True),
        sa.Column("newest_at", TS, nullable=True),
        sa.Column("object_id", sa.UUID(), nullable=False),
        sa.Column("provider", sa.String(length=120), nullable=False),
        sa.Column("created_at", TS, server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["object_id"],
            ["stored_objects.id"],
            name=op.f("fk_retention_archives_object_id_stored_objects"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retention_archives")),
    )
    op.create_index("ix_retention_archives_created", "retention_archives", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_retention_archives_created", table_name="retention_archives")
    op.drop_table("retention_archives")
