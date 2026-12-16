"""Audit log hash chain: verification and the retention purge that preserves it.

Each entry stores ``row_hash = sha256(prev_hash | canonical row)`` (computed by the
``audit_chain`` database trigger). Verification recomputes every hash in SQL and checks
that each entry points to the one before it, so an edited, inserted or deleted entry is
detected.

Limits (stated honestly): the chain lives in the same database. Someone with full
database-owner rights could rebuild it end to end. Record the chain head shown by
``verify()`` outside VEXORA (e.g. in a ticket or a SIEM) from time to time; a later head
must then still extend it.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.core.audit import service as audit
from vexora.db.base import utcnow

GENESIS = "0" * 64
MIN_RETENTION_DAYS = 90

VERIFY_SQL = text("""
WITH c AS (
    SELECT seq, occurred_at, prev_hash, row_hash,
           row_hash = encode(sha256(convert_to(prev_hash || '|' || audit_canonical(a), 'UTF8')),
                             'hex') AS hash_ok,
           lag(row_hash) OVER (ORDER BY seq) AS expected_prev,
           row_number() OVER (ORDER BY seq) AS rn
    FROM audit_logs a
)
SELECT count(*) AS entries,
       min(seq) AS first_seq,
       max(seq) AS last_seq,
       min(seq) FILTER (WHERE NOT hash_ok) AS first_bad_hash,
       min(seq) FILTER (WHERE rn > 1 AND prev_hash IS DISTINCT FROM expected_prev)
           AS first_bad_link,
       count(*) FILTER (WHERE NOT hash_ok) AS bad_hashes,
       (SELECT prev_hash FROM c WHERE rn = 1) AS start_prev,
       (SELECT row_hash FROM c ORDER BY seq DESC LIMIT 1) AS head,
       (SELECT occurred_at FROM c ORDER BY seq DESC LIMIT 1) AS head_at
FROM c
""")


async def verify(db: AsyncSession) -> dict[str, Any]:
    r = (await db.execute(VERIFY_SQL)).mappings().one()
    anchor = await db.scalar(
        text(
            "SELECT details->>'anchor' FROM audit_logs WHERE action = 'audit.retention_purge' "
            "ORDER BY seq DESC LIMIT 1"
        )
    )
    expected_start = anchor or GENESIS
    problems: list[str] = []
    if r["first_bad_hash"] is not None:
        problems.append(
            f"{r['bad_hashes']} entr(y/ies) whose content no longer matches its "
            f"hash; first at #{r['first_bad_hash']} (edited)"
        )
    if r["first_bad_link"] is not None:
        problems.append(
            f"chain broken before #{r['first_bad_link']} (an entry was removed or inserted)"
        )
    if r["entries"] and r["start_prev"] != expected_start:
        problems.append(
            "the oldest entry does not continue from the genesis or from the last "
            "recorded retention purge (entries were removed at the start)"
        )
    return {
        "ok": not problems,
        "entries": int(r["entries"] or 0),
        "first_seq": r["first_seq"],
        "last_seq": r["last_seq"],
        "head_hash": r["head"],
        "head_at": r["head_at"].isoformat() if r["head_at"] else None,
        "starts_from": "retention purge anchor" if anchor else "genesis",
        "problems": problems,
        "verified_at": utcnow().isoformat(),
    }


async def purge_before(
    db: AsyncSession, days: int, actor: Actor, *, max_seq: int | None = None
) -> dict[str, Any]:
    """Delete the oldest entries (a prefix of the chain) older than ``days``.

    ``max_seq`` caps the prefix (retention archive: only entries already archived).
    The database refuses to delete anything younger than 90 days. The hash of the last
    removed entry is recorded in a new audit entry (``anchor``), from which verification
    continues.
    """
    days = max(MIN_RETENTION_DAYS, int(days))
    cutoff = utcnow() - timedelta(days=days)
    newest_kept = await db.scalar(
        text("SELECT min(seq) FROM audit_logs WHERE occurred_at >= :c"), {"c": cutoff}
    )
    if newest_kept is None:
        return {"deleted": 0}
    through = await db.scalar(
        text("SELECT max(seq) FROM audit_logs WHERE seq < :s"), {"s": newest_kept}
    )
    if through is not None and max_seq is not None:
        through = min(int(through), int(max_seq))  # never beyond what was archived
    if through is None:
        return {"deleted": 0}
    anchor = await db.scalar(text("SELECT row_hash FROM audit_logs WHERE seq = :s"), {"s": through})
    await db.execute(text("SET LOCAL vexora.audit_purge = 'on'"))
    res = await db.execute(text("DELETE FROM audit_logs WHERE seq <= :s"), {"s": through})
    await db.execute(text("SET LOCAL vexora.audit_purge = 'off'"))
    deleted = int(res.rowcount or 0)
    audit.record(
        db,
        category="configuration",
        action="audit.retention_purge",
        actor=actor,
        details={
            "deleted": deleted,
            "through_seq": int(through),
            "anchor": anchor,
            "older_than_days": days,
            "cutoff": cutoff.isoformat(),
        },
    )
    await db.commit()
    return {"deleted": deleted, "through_seq": int(through)}
