"""Recommended retention defaults: existing installations keep their current periods

New installations now default to the recommended retention periods (audit log 365 days,
closed alerts 180, Copilot conversations and hunt results 90). An installation that already
has users kept everything until now (the old default was 0 = keep forever), so this migration
writes 0 for every period it has not set explicitly: upgrading never starts deleting data.
Administrators apply the recommended periods in General Settings.

Revision ID: d8e4b1c7f2a9
Revises: c3f9a7e1d5b2
Create Date: 2026-12-18 10:00:00.000000
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d8e4b1c7f2a9"
down_revision: str | None = "c3f9a7e1d5b2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PERIODS = ("audit_days", "closed_alert_days", "copilot_days", "hunt_run_days")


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
