"""Link alerts to the entity registry (idempotent; safe to re-run)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.soc_operations.correlation.models import ENTITY_TYPES

# Entities from structured alert fields, plus the asset as a host.
_NORM = """
WITH src AS (
    SELECT a.id AS alert_id, a.event_time, e->>'type' AS type, e->>'value' AS value
    FROM alerts a, jsonb_array_elements(a.entities) e
    WHERE a.id = ANY(:ids) AND e->>'type' = ANY(:types) AND coalesce(e->>'value', '') <> ''
    UNION
    SELECT a.id, a.event_time, 'host', a.asset FROM alerts a
    WHERE a.id = ANY(:ids) AND coalesce(a.asset, '') <> ''
), norm AS (
    SELECT DISTINCT ON (alert_id, type, lower(value))
        alert_id, event_time, type, left(value, 512) AS value, left(lower(btrim(value)), 512) AS key
    FROM src
)
"""

UPSERT_ENTITIES = text(
    _NORM
    + """
INSERT INTO entities (id, type, key, value, first_seen, last_seen, alert_count)
SELECT gen_random_uuid(), type, key, min(value), min(event_time), max(event_time), 0
FROM norm GROUP BY type, key
ON CONFLICT (type, key) DO UPDATE SET
    first_seen = LEAST(entities.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(entities.last_seen, EXCLUDED.last_seen)
"""
)

INSERT_LINKS = text(
    _NORM
    + """
INSERT INTO alert_entities (alert_id, entity_id, event_time)
SELECT n.alert_id, en.id, n.event_time
FROM norm n JOIN entities en ON en.type = n.type AND en.key = n.key
ON CONFLICT DO NOTHING
RETURNING entity_id
"""
)

RECOUNT = text("""
UPDATE entities SET alert_count = (
    SELECT count(*) FROM alert_entities ae WHERE ae.entity_id = entities.id)
WHERE id = ANY(:eids)
""")


async def link_alerts(db: AsyncSession, alert_ids: Sequence[uuid.UUID]) -> int:
    """Register the entities of these alerts. Returns the number of new links."""
    if not alert_ids:
        return 0
    params = {"ids": list(alert_ids), "types": list(ENTITY_TYPES)}
    await db.execute(UPSERT_ENTITIES, params)
    linked = list((await db.execute(INSERT_LINKS, params)).scalars().all())
    if linked:
        await db.execute(RECOUNT, {"eids": list(set(linked))})
    return len(linked)
