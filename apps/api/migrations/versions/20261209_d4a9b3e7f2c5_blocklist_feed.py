"""blocklist feed for firewalls that pull the IPs VEXORA blocks

Revision ID: d4a9b3e7f2c5
Revises: c3f8a2d6e1b4
Create Date: 2026-12-09 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "d4a9b3e7f2c5"
down_revision: str | None = "c3f8a2d6e1b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "blocklist_entries",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column("value", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["connector_id"],
            ["connectors.id"],
            name=op.f("fk_blocklist_entries_connector_id_connectors"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_blocklist_entries")),
        sa.UniqueConstraint("connector_id", "value", name="uq_blocklist_entries_value"),
    )
    op.create_index(
        "ix_blocklist_entries_connector", "blocklist_entries", ["connector_id"], unique=False
    )
    op.create_table(
        "blocklist_feeds",
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column("token_sha256", sa.String(length=64), nullable=True),
        sa.Column("token_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_pull_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_pull_ip", postgresql.INET(), nullable=True),
        sa.Column("pulls", sa.Integer(), server_default="0", nullable=False),
        sa.ForeignKeyConstraint(
            ["connector_id"],
            ["connectors.id"],
            name=op.f("fk_blocklist_feeds_connector_id_connectors"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("connector_id", name=op.f("pk_blocklist_feeds")),
    )


def downgrade() -> None:
    op.drop_table("blocklist_feeds")
    op.drop_index("ix_blocklist_entries_connector", table_name="blocklist_entries")
    op.drop_table("blocklist_entries")
