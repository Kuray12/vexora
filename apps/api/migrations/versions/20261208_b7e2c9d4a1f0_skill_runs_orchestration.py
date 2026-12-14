"""skill runs started by the orchestrator: link to the orchestration run and step

Revision ID: b7e2c9d4a1f0
Revises: ad4f5b2e7e43
Create Date: 2026-12-08 18:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "b7e2c9d4a1f0"
down_revision: str | None = "ad4f5b2e7e43"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "skill_runs",
        sa.Column("triggered_by", sa.String(length=16), server_default="user", nullable=False),
    )
    op.add_column("skill_runs", sa.Column("orchestration_run_id", sa.UUID(), nullable=True))
    op.add_column("skill_runs", sa.Column("orchestration_step_seq", sa.Integer(), nullable=True))
    op.create_index(
        op.f("ix_skill_runs_orchestration_run_id"),
        "skill_runs",
        ["orchestration_run_id"],
        unique=False,
    )
    op.create_foreign_key(
        op.f("fk_skill_runs_orchestration_run_id_orchestration_runs"),
        "skill_runs",
        "orchestration_runs",
        ["orchestration_run_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("fk_skill_runs_orchestration_run_id_orchestration_runs"),
        "skill_runs",
        type_="foreignkey",
    )
    op.drop_index(op.f("ix_skill_runs_orchestration_run_id"), table_name="skill_runs")
    op.drop_column("skill_runs", "orchestration_step_seq")
    op.drop_column("skill_runs", "orchestration_run_id")
    op.drop_column("skill_runs", "triggered_by")
