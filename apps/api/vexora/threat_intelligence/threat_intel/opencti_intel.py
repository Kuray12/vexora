"""OpenCTI adversary context: actors, ATT&CK techniques, targets and indicator attribution.

Read-only GraphQL queries (validated against OpenCTI 7.x). Synced in stages, each
with its own incremental ``updated_at`` cursor and resumable page token, sharing
the sync job's page budget.
"""

from __future__ import annotations

import copy
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, literal_column
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.models import Connector, ConnectorSyncJob
from vexora.threat_intelligence.threat_intel.adapters import parse_time
from vexora.threat_intelligence.threat_intel.models import (
    ActorRelation,
    AttackTechnique,
    IndicatorActor,
    ThreatActor,
)

PAGE = 500
ACTOR_TYPES = {  # OpenCTI entity_type -> VEXORA kind
    "Intrusion-Set": "intrusion_set",
    "Threat-Actor-Group": "threat_actor",
    "Campaign": "campaign",
    "Malware": "malware",
}
_COMMON = (
    "id standard_id entity_type name aliases description first_seen last_seen confidence "
    "updated_at objectLabel { value } objectMarking { definition } "
    "externalReferences { edges { node { source_name external_id url } } }"
)
_ACTOR_Q = {
    "intrusion_set": (
        "intrusionSets",
        "resource_level primary_motivation secondary_motivations goals",
    ),
    "threat_actor": (
        "threatActorsGroup",
        "sophistication resource_level primary_motivation threat_actor_types roles goals",
    ),
    "campaign": ("campaigns", "objective"),
    "malware": ("malwares", "is_family malware_types"),
}
_REL_Q = {
    "uses": (
        "uses",
        list(ACTOR_TYPES),
        ["Attack-Pattern"],
        "to { ... on AttackPattern { standard_id name x_mitre_id } }",
    ),
    "targets": (
        "targets",
        list(ACTOR_TYPES),
        ["Sector", "Country", "Region"],
        "to { ... on BasicObject { entity_type } ... on Sector { name } ... on Country { name } "
        "... on Region { name } }",
    ),
    "indicates": (
        "indicates",
        ["Indicator"],
        list(ACTOR_TYPES),
        "to { ... on StixCoreObject { standard_id } }",
    ),
}
STAGES = [
    "techniques",
    "intrusion_set",
    "threat_actor",
    "campaign",
    "malware",
    "uses",
    "targets",
    "indicates",
]
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CITATION_RE = re.compile(r"\s*\(Citation:[^)]*\)")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")


def real_date(v: Any) -> datetime | None:
    """OpenCTI stores unknown first/last seen as 1970-01-01 and 5138-11-16: treat as unknown."""
    d = parse_time(v)
    if d is None or d.year <= 1970 or d > datetime(2200, 1, 1, tzinfo=UTC):
        return None
    return d


def clean_description(text: str | None) -> str | None:
    if not text:
        return None
    text = CITATION_RE.sub("", text)
    text = MD_LINK_RE.sub(r"\1", text)
    return text.strip()[:8000] or None


def _filters(since: datetime | None) -> dict[str, Any] | None:
    if since is None:
        return None
    return {
        "mode": "and",
        "filterGroups": [],
        "filters": [
            {"key": "updated_at", "values": [since.isoformat()], "operator": "gt", "mode": "or"}
        ],
    }


def _tlp(markings: list[str]) -> str | None:
    for m in markings:
        if m.upper().startswith("TLP:"):
            return m.lower()
    return None


def parse_actor(node: dict[str, Any], kind: str) -> dict[str, Any] | None:
    ref, name = node.get("standard_id"), cm.s(node.get("name"), 300)
    if not ref or not name:
        return None
    refs = [
        {
            "source": cm.s(e["node"].get("source_name"), 100),
            "id": cm.s(e["node"].get("external_id"), 100),
            "url": cm.s(e["node"].get("url"), 500),
        }
        for e in ((node.get("externalReferences") or {}).get("edges") or [])[:15]
        if e.get("node")
    ]
    attr_keys = {
        "resource_level",
        "primary_motivation",
        "secondary_motivations",
        "goals",
        "sophistication",
        "threat_actor_types",
        "roles",
        "objective",
        "is_family",
        "malware_types",
    }
    attrs = {k: v for k, v in node.items() if k in attr_keys and v not in (None, [], "")}
    return {
        "source_ref": ref[:128],
        "kind": kind,
        "name": name,
        "aliases": [a for a in (node.get("aliases") or []) if isinstance(a, str)][:30],
        "description": clean_description(node.get("description")),
        "first_seen": real_date(node.get("first_seen")),
        "last_seen": real_date(node.get("last_seen")),
        "confidence": cm.to_int(node.get("confidence")),
        "labels": [x.get("value") for x in node.get("objectLabel") or [] if x.get("value")][:30],
        "tlp": _tlp([m.get("definition") or "" for m in node.get("objectMarking") or []]),
        "external_refs": refs,
        "attrs": attrs,
        "source_updated_at": parse_time(node.get("updated_at")),
    }


async def _page(
    adapter: Any, query: str, field: str, since: datetime | None, token: Any
) -> tuple[list[dict[str, Any]], Any]:
    data = await adapter._gql(query, {"first": PAGE, "after": token, "filters": _filters(since)})
    conn = data.get(field) or {}
    nodes = [e["node"] for e in conn.get("edges") or [] if e.get("node")]
    info = conn.get("pageInfo") or {}
    return nodes, (info.get("endCursor") if info.get("hasNextPage") else None)


def actor_query(kind: str) -> tuple[str, str]:
    field, extra = _ACTOR_Q[kind]
    return (
        f"query A($first: Int, $after: ID, $filters: FilterGroup) {{ {field}(first: $first, "
        f"after: $after, filters: $filters, orderBy: updated_at, orderMode: asc) {{ edges {{ node "
        f"{{ {_COMMON} {extra} }} }} pageInfo {{ endCursor hasNextPage }} }} }}",
        field,
    )


def relation_query(stage: str) -> str:
    rel, from_types, to_types, to_sel = _REL_Q[stage]
    return (
        "query R($first: Int, $after: ID, $filters: FilterGroup) { stixCoreRelationships("
        f'first: $first, after: $after, filters: $filters, relationship_type: ["{rel}"], '
        f"fromTypes: {_gql_list(from_types)}, toTypes: {_gql_list(to_types)}, "
        "orderBy: updated_at, orderMode: asc) { edges { node { standard_id updated_at "
        "from { ... on BasicObject { entity_type } ... on StixCoreObject { standard_id } } "
        f"{to_sel} }} }} pageInfo {{ endCursor hasNextPage }} }} }}"
    )


TECHNIQUE_QUERY = (
    "query T($first: Int, $after: ID, $filters: FilterGroup) { attackPatterns(first: $first, "
    "after: $after, filters: $filters, orderBy: updated_at, orderMode: asc) { edges { node { "
    "name x_mitre_id killChainPhases { kill_chain_name phase_name } } } "
    "pageInfo { endCursor hasNextPage } } }"
)


def _gql_list(items: list[str]) -> str:
    return "[" + ", ".join(f'"{i}"' for i in items) + "]"


async def _store_actors(db: AsyncSession, cid: Any, rows: list[dict[str, Any]]) -> tuple[int, int]:
    if not rows:
        return 0, 0
    now = utcnow()
    vals = [{"connector_id": cid, "imported_at": now, **r} for r in rows]
    stmt = insert(ThreatActor).values(vals)
    upd = {k: getattr(stmt.excluded, k) for k in rows[0] if k != "source_ref"}
    stmt = stmt.on_conflict_do_update(constraint="uq_ti_actors_source_ref", set_=upd).returning(
        literal_column("(xmax = 0)")
    )
    flags = (await db.execute(stmt)).scalars().all()
    new = sum(1 for f in flags if f)
    return new, len(flags) - new


def parse_technique(node: dict[str, Any]) -> dict[str, Any] | None:
    tid = (node.get("x_mitre_id") or "").strip().upper()
    if not TECH_RE.match(tid):
        return None
    name = cm.s(node.get("name"), 300) or tid
    tactics = sorted(
        {
            (k.get("phase_name") or "").strip()
            for k in node.get("killChainPhases") or []
            if (k.get("kill_chain_name") or "").startswith("mitre-")
        }
        - {""}
    )
    return {"technique_id": tid, "name": name, "tactics": tactics}


async def _store_techniques(db: AsyncSession, rows: list[dict[str, Any]]) -> tuple[int, int]:
    # Several objects can carry the same ATT&CK id (e.g. per framework version); keep the
    # one with a real name.
    best: dict[str, dict[str, Any]] = {}
    for r in rows:
        cur = best.get(r["technique_id"])
        if cur is None or (cur["name"] == cur["technique_id"] and r["name"] != r["technique_id"]):
            best[r["technique_id"]] = {**r, "updated_at": utcnow()}
    if not best:
        return 0, 0
    stmt = insert(AttackTechnique).values(list(best.values()))
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=["technique_id"],
        set_={
            # never replace a real name with a bare id
            "name": case((ex.name == ex.technique_id, AttackTechnique.name), else_=ex.name),
            "tactics": case(
                (
                    literal_column("jsonb_array_length(excluded.tactics)") == 0,
                    AttackTechnique.tactics,
                ),
                else_=ex.tactics,
            ),
            "updated_at": ex.updated_at,
        },
    ).returning(literal_column("(xmax = 0)"))
    flags = (await db.execute(stmt)).scalars().all()
    new = sum(1 for f in flags if f)
    return new, len(flags) - new


async def _store_relations(
    db: AsyncSession, cid: Any, stage: str, nodes: list[dict[str, Any]]
) -> tuple[int, int]:
    if stage == "indicates":
        rows = {
            (n["from"]["standard_id"], n["to"]["standard_id"])
            for n in nodes
            if (n.get("from") or {}).get("standard_id") and (n.get("to") or {}).get("standard_id")
        }
        if not rows:
            return 0, 0
        stmt = (
            insert(IndicatorActor)
            .values([{"connector_id": cid, "indicator_ref": i, "actor_ref": a} for i, a in rows])
            .on_conflict_do_nothing()
            .returning(literal_column("1"))
        )
        new = len((await db.execute(stmt)).scalars().all())
        return new, len(rows) - new
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    techniques = []
    for n in nodes:
        actor = (n.get("from") or {}).get("standard_id")
        to = n.get("to") or {}
        if not actor or (n.get("from") or {}).get("entity_type") not in ACTOR_TYPES:
            continue
        if stage == "uses":
            t = parse_technique(to)
            if not t:
                continue
            techniques.append(t)
            kind, value = "technique", t["technique_id"]
        else:
            kind = {"Sector": "sector", "Country": "country", "Region": "region"}.get(
                to.get("entity_type") or ""
            )
            value = cm.s(to.get("name"), 300)
            if not kind or not value:
                continue
        out[(actor[:128], kind, value)] = {
            "connector_id": cid,
            "actor_ref": actor[:128],
            "rel": stage,
            "target_kind": kind,
            "value": value,
            "source_ref": cm.s(n.get("standard_id"), 128),
            "updated_at": parse_time(n.get("updated_at")),
        }
    if techniques:
        await _store_techniques(db, techniques)
    if not out:
        return 0, 0
    stmt = insert(ActorRelation).values(list(out.values()))
    stmt = stmt.on_conflict_do_update(
        index_elements=["connector_id", "actor_ref", "rel", "target_kind", "value"],
        set_={"source_ref": stmt.excluded.source_ref, "updated_at": stmt.excluded.updated_at},
    ).returning(literal_column("(xmax = 0)"))
    flags = (await db.execute(stmt)).scalars().all()
    new = sum(1 for f in flags if f)
    return new, len(flags) - new


def _save(c: Connector, state: dict[str, Any]) -> None:
    # A fresh deep copy: mutating a dict already held by the JSONB attribute would make the
    # old and new values compare equal, and SQLAlchemy would silently skip the update.
    c.cursor = {**copy.deepcopy(c.cursor or {}), "intel": copy.deepcopy(state)}


async def sync_stages(
    db: AsyncSession, c: Connector, adapter: Any, job: ConnectorSyncJob, max_pages: int
) -> bool:
    """Run the adversary-context stages within the remaining page budget.

    Returns True when every stage is up to date (no backlog left).
    """
    state: dict[str, Any] = dict((c.cursor or {}).get("intel") or {})
    started = utcnow().isoformat()
    # While the initial import (or a backlog) is unfinished, finished stages are not
    # re-read, so the page budget goes to the stages that still have data waiting.
    backlog = any(
        (state.get(st) or {}).get("resume") or "since" not in (state.get(st) or {}) for st in STAGES
    )
    for stage in STAGES:
        st = dict(state.get(stage) or {})
        if backlog and "since" in st and not st.get("resume"):
            continue
        resume = st.get("resume")
        token = resume["token"] if resume else None
        since_raw = resume["since"] if resume else st.get("since")
        since = datetime.fromisoformat(since_raw) if since_raw else None
        while True:
            if job.pages >= max_pages:
                st["resume"] = {
                    "token": token,
                    "since": since.isoformat() if since else None,
                    "started": (resume or {}).get("started") or started,
                }
                state[stage] = st
                _save(c, state)
                return False
            if stage == "techniques":
                nodes, token = await _page(adapter, TECHNIQUE_QUERY, "attackPatterns", since, token)
                rows = [t for n in nodes if (t := parse_technique(n))]
                new, upd = await _store_techniques(db, rows)
            elif stage in _ACTOR_Q:
                q, field = actor_query(stage)
                nodes, token = await _page(adapter, q, field, since, token)
                rows = [a for n in nodes if (a := parse_actor(n, stage))]
                new, upd = await _store_actors(db, c.id, rows)
            else:
                nodes, token = await _page(
                    adapter, relation_query(stage), "stixCoreRelationships", since, token
                )
                new, upd = await _store_relations(db, c.id, stage, nodes)
            job.pages += 1
            job.fetched += len(nodes)
            job.inserted += new
            job.duplicates += upd
            await db.commit()
            if token is None:
                break
            resume = resume or {"started": started}
        done_at = (resume or {}).get("started") or started
        state[stage] = {"since": done_at, "count_at": utcnow().isoformat()}
        _save(c, state)
    return True
