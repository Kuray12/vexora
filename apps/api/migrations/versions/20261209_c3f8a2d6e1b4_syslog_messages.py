"""syslog ingestion queue for firewalls and network security devices

Revision ID: c3f8a2d6e1b4
Revises: b7e2c9d4a1f0
Create Date: 2026-12-09 09:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c3f8a2d6e1b4"
down_revision: str | None = "b7e2c9d4a1f0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "syslog_messages",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("source_ip", postgresql.INET(), nullable=False),
        sa.Column("event_id", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("time_ms", sa.BigInteger(), nullable=True),
        sa.Column("document", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.ForeignKeyConstraint(
            ["connector_id"],
            ["connectors.id"],
            name=op.f("fk_syslog_messages_connector_id_connectors"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_syslog_messages")),
    )
    op.create_index(
        "ix_syslog_messages_connector", "syslog_messages", ["connector_id", "id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_syslog_messages_connector", table_name="syslog_messages")
    op.drop_table("syslog_messages")
