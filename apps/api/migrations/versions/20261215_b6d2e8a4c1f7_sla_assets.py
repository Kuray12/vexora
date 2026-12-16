"""SLA due times on incidents and cases, asset inventory, removal of the pentest/DevSecOps agents

Revision ID: b6d2e8a4c1f7
Revises: f3a8d1c6b2e9
Create Date: 2026-12-15 10:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b6d2e8a4c1f7"
down_revision: str | None = "f3a8d1c6b2e9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)
J = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    # --- SLA ---------------------------------------------------------------------------
    for col in ("sla_ack_due_at", "sla_contain_due_at", "sla_close_due_at"):
        op.add_column("incidents", sa.Column(col, TS, nullable=True))
    op.add_column(
        "incidents",
        sa.Column("sla_notified", J, nullable=False, server_default=sa.text("'[]'::jsonb")),
    )
    op.add_column("investigations", sa.Column("sla_due_at", TS, nullable=True))
    op.add_column(
        "investigations",
        sa.Column("sla_notified", J, nullable=False, server_default=sa.text("'[]'::jsonb")),
    )

    # --- asset inventory ----------------------------------------------------------------
    op.create_table(
        "assets",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("hostname", sa.String(length=253), nullable=False),
        sa.Column("short_name", sa.String(length=253), nullable=False),
        sa.Column("ips", J, nullable=False),
        sa.Column("os", sa.String(length=200), nullable=True),
        sa.Column("criticality", sa.String(length=16), nullable=True),
        sa.Column("environment", sa.String(length=16), nullable=True),
        sa.Column("owner", sa.String(length=200), nullable=True),
        sa.Column("business_unit", sa.String(length=200), nullable=True),
        sa.Column("location", sa.String(length=200), nullable=True),
        sa.Column("tags", J, nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("sources", J, nullable=False),
        sa.Column("first_seen_at", TS, nullable=True),
        sa.Column("last_seen_at", TS, nullable=True),
        sa.Column("updated_by_id", sa.UUID(), nullable=True),
        sa.Column("created_at", TS, server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "criticality IS NULL OR criticality IN ('critical','high','medium','low')",
            name=op.f("ck_assets_criticality_valid"),
        ),
        sa.CheckConstraint(
            "environment IS NULL OR environment IN "
            "('production','staging','development','test','other')",
            name=op.f("ck_assets_environment_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_id"],
            ["users.id"],
            name=op.f("fk_assets_updated_by_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint("hostname", name=op.f("uq_assets_hostname")),
    )
    op.create_index("ix_assets_short_name", "assets", ["short_name"])
    op.create_index("ix_assets_ips", "assets", ["ips"], postgresql_using="gin")
    op.create_index("ix_assets_last_seen", "assets", ["last_seen_at"])

    # --- penetration tester / DevSecOps agents removed ----------------------------------
    # Scheduled DevSecOps reviews can no longer run; their history goes with them.
    op.execute(
        "DELETE FROM scheduled_operation_executions WHERE schedule_id IN "
        "(SELECT id FROM scheduled_operations WHERE operation = 'devsecops_review')"
    )
    op.execute("DELETE FROM scheduled_operations WHERE operation = 'devsecops_review'")
    # Agent rows still referenced by past orchestration steps stay (history), hidden by the API.
    op.execute(
        "DELETE FROM agent_definitions d WHERE d.key IN ('penetration_tester', "
        "'devsecops_analyst') AND NOT EXISTS "
        "(SELECT 1 FROM orchestration_steps s WHERE s.agent_key = d.key)"
    )


def downgrade() -> None:
    op.drop_index("ix_assets_last_seen", table_name="assets")
    op.drop_index("ix_assets_ips", table_name="assets")
    op.drop_index("ix_assets_short_name", table_name="assets")
    op.drop_table("assets")
    op.drop_column("investigations", "sla_notified")
    op.drop_column("investigations", "sla_due_at")
    for col in ("sla_notified", "sla_close_due_at", "sla_contain_due_at", "sla_ack_due_at"):
        op.drop_column("incidents", col)
    # The removed agent definitions are re-created by sync_agents only if the code defines them.
