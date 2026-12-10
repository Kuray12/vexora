"""audit hash chain

Revision ID: dbf4f9e739f4
Revises: 4da280a80322
Create Date: 2026-11-19 20:41:53.303142
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "dbf4f9e739f4"
down_revision: str | None = "4da280a80322"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


CANONICAL = """
CREATE FUNCTION audit_canonical(r audit_logs) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT concat_ws('|',
        r.id::text,
        to_char(r.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
        r.category, r.action, r.outcome,
        coalesce(r.actor_user_id::text, ''), coalesce(r.actor_label, ''),
        coalesce(host(r.actor_ip), ''), coalesce(r.user_agent, ''), coalesce(r.request_id, ''),
        coalesce(r.resource_type, ''), coalesce(r.resource_id, ''),
        r.details::text)
$$;
"""

ROW_HASH = "encode(sha256(convert_to({prev} || '|' || audit_canonical({row}), 'UTF8')), 'hex')"

CHAIN = (
    """
CREATE FUNCTION audit_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    prev text;
BEGIN
    -- serialise appends so the chain order equals the commit order
    PERFORM pg_advisory_xact_lock(735201911);
    NEW.seq := nextval('audit_chain_seq');
    SELECT row_hash INTO prev FROM audit_logs ORDER BY seq DESC LIMIT 1;
    NEW.prev_hash := coalesce(prev, repeat('0', 64));
    NEW.row_hash := """
    + ROW_HASH.format(prev="NEW.prev_hash", row="NEW")
    + """;
    RETURN NEW;
END;
$$;
"""
)

# DELETE is allowed only inside the retention procedure (session flag) and never for
# entries younger than 90 days; UPDATE and TRUNCATE stay forbidden.
IMMUTABLE = """
CREATE OR REPLACE FUNCTION audit_logs_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('vexora.audit_purge', true) = 'on'
       AND OLD.occurred_at < now() - interval '90 days' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_logs is append-only (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
"""


def upgrade() -> None:
    op.add_column("audit_logs", sa.Column("seq", sa.BigInteger(), nullable=True))
    op.add_column("audit_logs", sa.Column("prev_hash", sa.String(length=64), nullable=True))
    op.add_column("audit_logs", sa.Column("row_hash", sa.String(length=64), nullable=True))
    op.execute("CREATE SEQUENCE audit_chain_seq")
    op.execute(CANONICAL)
    # Backfill existing entries in chronological order (the no-update trigger is paused
    # for this one statement-set only).
    op.execute("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete")
    op.execute("""
        UPDATE audit_logs a SET seq = o.n
        FROM (SELECT id, row_number() OVER (ORDER BY occurred_at, id) AS n FROM audit_logs) o
        WHERE a.id = o.id
    """)
    op.execute(
        """
        DO $$
        DECLARE r audit_logs; prev text := repeat('0', 64);
        BEGIN
            FOR r IN SELECT * FROM audit_logs ORDER BY seq LOOP
                UPDATE audit_logs SET prev_hash = prev,
                    row_hash = """
        + ROW_HASH.format(prev="prev", row="r")
        + """
                WHERE id = r.id RETURNING row_hash INTO prev;
            END LOOP;
        END $$;
    """
    )
    op.execute("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete")
    op.execute(
        "SELECT setval('audit_chain_seq', coalesce((SELECT max(seq) FROM audit_logs), 0) + 1, false)"
    )
    op.alter_column("audit_logs", "seq", nullable=False)
    op.alter_column("audit_logs", "prev_hash", nullable=False)
    op.alter_column("audit_logs", "row_hash", nullable=False)
    op.create_unique_constraint(op.f("uq_audit_logs_seq"), "audit_logs", ["seq"])
    op.execute(CHAIN)
    op.execute(
        "CREATE TRIGGER audit_logs_chain BEFORE INSERT ON audit_logs "
        "FOR EACH ROW EXECUTE FUNCTION audit_chain();"
    )
    op.execute(IMMUTABLE)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS audit_logs_chain ON audit_logs;")
    op.execute("DROP FUNCTION IF EXISTS audit_chain();")
    op.drop_constraint(op.f("uq_audit_logs_seq"), "audit_logs", type_="unique")
    op.drop_column("audit_logs", "row_hash")
    op.drop_column("audit_logs", "prev_hash")
    op.drop_column("audit_logs", "seq")
    op.execute("DROP FUNCTION IF EXISTS audit_canonical(audit_logs);")
    op.execute("DROP SEQUENCE IF EXISTS audit_chain_seq;")
    op.execute("""
        CREATE OR REPLACE FUNCTION audit_logs_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
    """)
