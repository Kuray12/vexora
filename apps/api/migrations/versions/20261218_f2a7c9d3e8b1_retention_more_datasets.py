"""Retention for cases, incidents, response actions and operational logs: keep existing data

New retention periods (cases 365 days, closed incidents 730 with the archive on, response
actions 730, operational logs 90) are the defaults of new installations. An installation that
already has users kept all of this until now, so this migration writes 0 (keep forever) for
each of them it has not set explicitly: upgrading never starts deleting data. Administrators
apply the recommended periods in General Settings.

Revision ID: f2a7c9d3e8b1
Revises: d8e4b1c7f2a9
Create Date: 2026-12-18 14:00:00.000000
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f2a7c9d3e8b1"
down_revision: str | None = "d8e4b1c7f2a9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PERIODS = ("case_days", "incident_days", "response_action_days", "operational_days")


def upgrade() -> None:
    bind = op.get_bind()
    if not bind.execute(sa.text("SELECT EXISTS (SELECT 1 FROM users)")).scalar():
        return  # new installation: the recommended defaults apply
    row = bind.execute(sa.text("SELECT value FROM system_settings WHERE key = 'retention'")).first()
    stored = dict(row[0] or {}) if row else {}
    value = {**{k: 0 for k in PERIODS}, **stored}
    if row:
        bind.execute(
            sa.text("UPDATE system_settings SET value = CAST(:v AS jsonb) WHERE key = 'retention'"),
            {"v": json.dumps(value)},
        )
    else:
        bind.execute(
            sa.text(
                "INSERT INTO system_settings (key, value, updated_at) "
                "VALUES ('retention', CAST(:v AS jsonb), now())"
            ),
            {"v": json.dumps(value)},
        )


def downgrade() -> None:
    pass  # the explicit values stay valid settings
