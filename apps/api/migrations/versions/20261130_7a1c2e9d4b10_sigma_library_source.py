"""sigma library source

Revision ID: 7a1c2e9d4b10
Revises: 453d6fbb59e6
Create Date: 2026-11-30 14:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "7a1c2e9d4b10"
down_revision: str | None = "453d6fbb59e6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "sigma_library_rules",
        sa.Column("source", sa.String(length=16), server_default="sigmahq", nullable=False),
    )
    op.create_index(
        "ix_sigma_library_rules_source", "sigma_library_rules", ["source"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_sigma_library_rules_source", table_name="sigma_library_rules")
    op.drop_column("sigma_library_rules", "source")
