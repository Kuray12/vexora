"""copilot skill assignment

Revision ID: 4da280a80322
Revises: a7d82e398b15
Create Date: 2026-11-19 19:38:17.863062
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "4da280a80322"
down_revision: str | None = "a7d82e398b15"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Instruction skills (SKILL.md, community) also guide the AI Copilot.
    op.execute(
        "UPDATE skills SET agents = agents || '[\"copilot\"]'::jsonb "
        "WHERE source IN ('skill_md', 'community') AND NOT agents ? 'copilot'"
    )


def downgrade() -> None:
    op.execute("UPDATE skills SET agents = agents - 'copilot'")
