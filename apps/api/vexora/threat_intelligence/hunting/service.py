"""Run analyst queries against a connected SIEM through read-only APIs only.

Supported: Wazuh Indexer and Elasticsearch (Lucene ``query_string`` on
``_search``, which cannot modify data), Microsoft Sentinel (Log Analytics
query API, read-only by design), Splunk (SPL restricted to an allowlist of
reporting commands, see ``guard``) and QRadar (a single AQL SELECT on Ariel).
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime
from typing import Any

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.hunting import guard

MAX_ROWS = 500
STORE_ROWS = 200
STORE_DOC_BYTES = 8000
INDEX_RE = re.compile(r"^[a-z0-9.*_\-,:]+$")


def valid_index(idx: str | None) -> bool:
    """Index pattern(s), comma separated. No part may be empty or start with '.': that
    excludes the '.'/'..' path segments (the index becomes a URL path segment) and hidden
    system indices. A ':' qualifier (cross-cluster) is checked on the part after it too.
    """
    if not idx or not INDEX_RE.match(idx):
        return False
    for part in idx.split(","):
        for name in (part, part.rsplit(":", 1)[-1]):
            if not name or name.startswith("."):
                return False
    return True


LANG = {
    "wazuh": "lucene",
    "elastic": "lucene",
    "microsoft": "kql",
    "splunk": "spl",
    "qradar": "aql",
}
HINT = {
    "lucene": "Lucene syntax, e.g. rule.groups:authentication_failed AND data.srcip:10.0.*",
    "kql": "KQL, e.g. SecurityEvent | where EventID == 4625 | summarize count() by Account",
    "spl": "SPL search terms and reporting commands only, e.g. "
    'sourcetype=linux_secure "Failed password" | stats count by src_ip',
    "aql": "One AQL SELECT, e.g. SELECT sourceip, COUNT(*) FROM events "
    "WHERE username = 'admin' GROUP BY sourceip",
}


def language_of(c: Connector) -> str | None:
    return LANG.get(c.vendor) if c.kind == "siem" else None


def _trim(doc: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(doc, default=str)
    if len(text) <= STORE_DOC_BYTES:
        return doc
    return {"_truncated": True, "excerpt": text[:STORE_DOC_BYTES]}


def _row_lucene(h: dict[str, Any], time_field: str, vendor: str) -> dict[str, Any]:
    d = h.get("_source") or {}
    if vendor == "wazuh":
        rule = d.get("rule") or {}
        title = rule.get("description")
        host = (d.get("agent") or {}).get("name")
        extra = {
            "rule_id": rule.get("id"),
            "level": rule.get("level"),
            "summary": cm.s(d.get("full_log"), 300),
        }
    else:
        title = cm.first(d, "kibana.alert.rule.name", "event.action", "message")
        host = cm.dotted(d, "host.name")
        extra = {"summary": cm.s(cm.first(d, "message", "kibana.alert.reason"), 300)}
    return {
        "time": cm.dotted(d, time_field),
        "ref": f"{h.get('_index')}/{h.get('_id')}",
        "title": cm.s(title, 300),
        "host": cm.s(host, 255),
        **extra,
        "doc": d,
    }


async def run(
    adapter: Any,
    c: Connector,
    cfg: Any,
    *,
    query: str,
    start: datetime,
    end: datetime,
    limit: int,
    index: str | None,
    allow_leading_wildcard: bool = False,  # only for queries generated from validated Sigma
    default_field: str | None = None,
) -> tuple[list[dict[str, Any]], bool, int]:
    """Returns (rows, truncated, duration_ms). Raises ConnectorError on failure."""
    t0 = time.monotonic()
    lang = language_of(c)
    if lang == "lucene":
        idx = index or cfg.index_pattern
        if not valid_index(idx):
            raise ConnectorError("invalid index pattern")
        tf = cfg.time_field
        body = {
            "size": min(limit, MAX_ROWS) + 1,
            "timeout": "25s",
            "track_total_hits": False,
            "sort": [{tf: {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {
                            "query_string": {
                                "query": query,
                                "allow_leading_wildcard": allow_leading_wildcard,
                                **({"default_field": default_field} if default_field else {}),
                                "default_operator": "AND",
                            }
                        }
                    ],
                    "filter": [
                        {
                            "range": {
                                tf: {
                                    "gte": int(start.timestamp() * 1000),
                                    "lte": int(end.timestamp() * 1000),
                                    "format": "epoch_millis",
                                }
                            }
                        }
                    ],
                }
            },
        }
        r = await adapter.request(
            "POST",
            f"/{idx}/_search",
            json=body,
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        if r.status_code >= 400:
            raise ConnectorError(f"query failed: {adapter.error(r)}")
        hits = (r.json().get("hits") or {}).get("hits") or []
        rows = [_row_lucene(h, tf, c.vendor) for h in hits]
    elif lang == "kql":
        rows_raw = await adapter.query(
            query,
            timespan=f"{start.isoformat()}/{end.isoformat()}",
            max_rows=min(limit, MAX_ROWS) + 1,
        )
        rows = [
            {
                "time": cm.s(r.get("TimeGenerated"), 64),
                "ref": cm.s(r.get("SystemAlertId") or r.get("_ResourceId"), 512),
                "title": cm.s(r.get("AlertName") or r.get("Activity") or r.get("EventID"), 300),
                "host": cm.s(r.get("Computer") or r.get("CompromisedEntity"), 255),
                "doc": r,
            }
            for r in rows_raw
        ]
    elif lang == "spl":
        from vexora.threat_intelligence.detection.executors import splunk_index_clause

        idx = index or adapter.index
        if not valid_index(idx):
            raise ConnectorError("invalid index")
        search = (
            f"search {splunk_index_clause(idx)} earliest={int(start.timestamp())} "
            f"latest={int(end.timestamp())} {guard.spl(query)} | head {min(limit, MAX_ROWS) + 1}"
        )
        rows = [
            {
                "time": cm.s(r.get("_time"), 64),
                "ref": cm.s(f"{r.get('_bkt')}:{r.get('_cd')}" if r.get("_cd") else None, 512),
                "title": cm.s(r.get("source") or r.get("sourcetype"), 300),
                "host": cm.s(r.get("host"), 255),
                "doc": r,
            }
            for r in await adapter._export(search, max_time=30)
        ]
    elif lang == "aql":
        from vexora.threat_intelligence.detection.executors import RuleQueryError, qradar_ariel

        minutes = max(1, int((end - start).total_seconds() // 60))
        n = min(limit, MAX_ROWS) + 1
        try:
            raw = await qradar_ariel(adapter, guard.aql(query, limit=n, minutes=minutes), limit=n)
        except RuleQueryError as exc:
            raise ConnectorError(str(exc)) from exc
        rows = [
            {
                "time": cm.s(r.get("starttime"), 64),
                "ref": None,
                "title": cm.s(r.get("qid") or r.get("category"), 300),
                "host": cm.s(r.get("sourceip") or r.get("logsourceid"), 255),
                "doc": r,
            }
            for r in raw
        ]
    else:
        raise ConnectorError("hunting is not supported for this connector type")
    truncated = len(rows) > limit
    return rows[:limit], truncated, int((time.monotonic() - t0) * 1000)


def stored(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {**{k: v for k, v in r.items() if k != "doc"}, "doc": _trim(r.get("doc") or {})}
        for r in rows[:STORE_ROWS]
    ]
