"""Brand monitoring: monitored brands and their lookalike domains

Revision ID: f3a8d1c6b2e9
Revises: e7b2c4d9a1f6
Create Date: 2026-12-14 15:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "f3a8d1c6b2e9"
down_revision: str | None = "e7b2c4d9a1f6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)
J = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    op.create_table(
        "brand_monitors",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("domains", J, nullable=False),
        sa.Column("keywords", J, nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_scan_at", TS, nullable=True),
        sa.Column("last_scan", J, nullable=True),
        sa.Column("last_ct_at", TS, nullable=True),
        sa.Column("last_ct", J, nullable=True),
        sa.Column("created_at", TS, server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_brand_monitors")),
        sa.UniqueConstraint("name", name=op.f("uq_brand_monitors_name")),
    )
    op.create_table(
        "brand_lookalikes",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("monitor_id", sa.UUID(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("display", sa.String(length=253), nullable=True),
        sa.Column("technique", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("imitates", sa.String(length=253), nullable=False),
        sa.Column("first_seen_at", TS, nullable=False),
        sa.Column("last_checked_at", TS, nullable=True),
        sa.Column("next_check_at", TS, nullable=False),
        sa.Column("registered", sa.Boolean(), nullable=False),
        sa.Column("a_records", J, nullable=False),
        sa.Column("mx_records", J, nullable=False),
        sa.Column("ns_records", J, nullable=False),
        sa.Column("web_state", sa.String(length=24), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("http_url", sa.String(length=1000), nullable=True),
        sa.Column("http_error", sa.String(length=200), nullable=True),
        sa.Column("final_url", sa.String(length=1000), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=True),
        sa.Column("registered_at", TS, nullable=True),
        sa.Column("expires_at", TS, nullable=True),
        sa.Column("registrar", sa.String(length=200), nullable=True),
        sa.Column("registration_source", sa.String(length=16), nullable=True),
        sa.Column("registration_error", sa.String(length=200), nullable=True),
        sa.Column("registration_checked_at", TS, nullable=True),
        sa.Column("cert_seen_at", TS, nullable=True),
        sa.Column("risk", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=10), nullable=False),
        sa.Column("reasons", J, nullable=False),
        sa.Column("history", J, nullable=False),
        sa.ForeignKeyConstraint(
            ["monitor_id"],
            ["brand_monitors.id"],
            name=op.f("fk_brand_lookalikes_monitor_id_brand_monitors"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_brand_lookalikes")),
        sa.UniqueConstraint("monitor_id", "domain", name=op.f("uq_brand_lookalikes_monitor_id")),
    )
    op.create_index("ix_brand_lookalikes_due", "brand_lookalikes", ["next_check_at"])
    op.create_index("ix_brand_lookalikes_monitor_risk", "brand_lookalikes", ["monitor_id", "risk"])


def downgrade() -> None:
    op.drop_index("ix_brand_lookalikes_monitor_risk", table_name="brand_lookalikes")
    op.drop_index("ix_brand_lookalikes_due", table_name="brand_lookalikes")
    op.drop_table("brand_lookalikes")
    op.drop_table("brand_monitors")
