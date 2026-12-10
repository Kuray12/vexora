"""Per-SIEM execution of compiled detection queries (read-only) and data probes.

Lucene SIEMs (Wazuh, Elastic) are batched through `_msearch` in runner.py. The others
run one rule at a time:

* Splunk: `search/jobs/export` with the rule (plain search terms only) between explicit
  epoch bounds, `| head`, and a `max_time` limit;
* Microsoft Sentinel: Log Analytics query API, with the window enforced by `timespan`;
* IBM QRadar: Ariel search (AQL) bounded on `starttime` plus `LAST n MINUTES`, polled with
  a timeout and deleted afterwards so it does not hold a search slot.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from vexora.integrations.connectors import common as cm
from vexora.integrations.connectors.base import CanonicalAlert, ConnectorError

ROW_LIMIT = 51
SPLUNK_MAX_TIME = 30  # seconds
QRADAR_TIMEOUT = 60.0  # seconds


class RuleQueryError(Exception):
    """The SIEM rejected or could not finish this rule's query (the SIEM itself is reachable)."""


def _rule_error(exc: ConnectorError) -> bool:
    msg = str(exc)
    return msg.startswith(("search failed", "query failed"))


def _ref(row: dict[str, Any]) -> str:
    return (
        "sha1:"
        + hashlib.sha1(  # noqa: S324 (identity of an event row, not security)
            json.dumps(row, sort_keys=True, default=str).encode()
        ).hexdigest()
    )


# --------------------------------------------------------------------------- Splunk


def splunk_index_clause(index: str) -> str:
    parts = [p.strip() for p in index.split(",") if p.strip()]
    if len(parts) == 1:
        return f"index={parts[0]}"
    return "(" + " OR ".join(f"index={p}" for p in parts) + ")"


async def splunk_run(
    adapter: Any, cfg: Any, q: str, start: datetime, end: datetime
) -> list[dict[str, Any]]:
    search = (
        f"search {splunk_index_clause(cfg.detection_index)} earliest={int(start.timestamp())} "
        f"latest={int(end.timestamp())} {q} | head {ROW_LIMIT}"
    )
    try:
        return await adapter._export(search, max_time=SPLUNK_MAX_TIME)  # type: ignore[no-any-return]
    except ConnectorError as exc:
        if _rule_error(exc):
            raise RuleQueryError(str(exc)) from exc
        raise


async def splunk_probe(adapter: Any, cfg: Any) -> dict[str, int]:
    rows = await adapter._export(
        f"| tstats count where {splunk_index_clause(cfg.detection_index)} "
        "earliest=-7d by sourcetype",
        max_time=SPLUNK_MAX_TIME,
    )
    needs = {"windows": 0, "windows_sysmon": 0, "linux_auditd": 0, "any": 0}
    auth = await adapter._export(
        f"search {splunk_index_clause(cfg.detection_index)} earliest=-24h tag=authentication "
        "| head 1 | stats count",
        max_time=SPLUNK_MAX_TIME,
    )
    needs["auth"] = int((auth[0] if auth else {}).get("count") or 0)
    for r in rows:
        st, n = str(r.get("sourcetype") or "").lower(), int(r.get("count") or 0)
        needs["any"] += n
        if "sysmon" in st:
            needs["windows_sysmon"] += n
        if "wineventlog" in st or "windows" in st:
            needs["windows"] += n
        if "linux_audit" in st or "auditd" in st:
            needs["linux_auditd"] += n
    return needs


# --------------------------------------------------------------------------- Sentinel


async def sentinel_run(
    adapter: Any, q: str, start: datetime, end: datetime
) -> list[dict[str, Any]]:
    try:
        return await adapter.query(  # type: ignore[no-any-return]
            q, timespan=f"{start.isoformat()}/{end.isoformat()}", max_rows=ROW_LIMIT
        )
    except ConnectorError as exc:
        if _rule_error(exc):
            raise RuleQueryError(str(exc)) from exc
        raise


async def sentinel_probe(adapter: Any, tables: list[str]) -> dict[str, int]:
    """Rows in the last 7 days per table / ASIM parser (0 when absent or not deployed)."""
    end = datetime.now(UTC)
    span = f"{(end - timedelta(days=7)).isoformat()}/{end.isoformat()}"
    out: dict[str, int] = {}
    for t in sorted(set(tables)):
        try:
            rows = await adapter.query(f"{t} | take 1 | count", timespan=span)
            out[t] = int((rows[0] if rows else {}).get("Count") or 0)
        except ConnectorError as exc:
            if not _rule_error(exc):
                raise
            out[t] = 0
    return out


# --------------------------------------------------------------------------- QRadar

QRADAR_COLUMNS = (
    "starttime, devicetime, sourceip, destinationip, sourceport, destinationport, username, "
    "LOGSOURCENAME(logsourceid) AS logsource, QIDNAME(qid) AS event_name, "
    "UTF8(payload) AS payload"
)


def qradar_aql(where: str, start: datetime, end: datetime) -> str:
    # `where` is compiled from a validated Sigma rule by the AQL backend (quoted values);
    # everything else is an integer.
    minutes = max(1, int((end - start).total_seconds() // 60) + 5)
    lo, hi = int(start.timestamp() * 1000), int(end.timestamp() * 1000)
    return (
        f"SELECT {QRADAR_COLUMNS} FROM events WHERE ({where}) "  # noqa: S608
        f"AND starttime > {lo} AND starttime <= {hi} "
        f"ORDER BY starttime ASC LIMIT {ROW_LIMIT} LAST {minutes} MINUTES"
    )


async def qradar_ariel(adapter: Any, aql: str, *, limit: int = ROW_LIMIT) -> list[dict[str, Any]]:
    r = await adapter.request("POST", "/api/ariel/searches", params={"query_expression": aql})
    if r.status_code >= 400:
        raise RuleQueryError(f"search failed: {adapter.error(r)}")
    sid = r.json().get("search_id")
    if not sid:
        raise RuleQueryError("search failed: no search id returned")
    try:
        deadline = time.monotonic() + QRADAR_TIMEOUT
        while True:
            st = await adapter.request("GET", f"/api/ariel/searches/{sid}")
            body = st.json() if st.status_code < 400 else {}
            status = body.get("status")
            if status == "COMPLETED":
                break
            if status in ("CANCELED", "ERROR") or st.status_code >= 400:
                raise RuleQueryError(
                    f"search failed: {body.get('error_messages') or adapter.error(st)}"
                )
            if time.monotonic() > deadline:
                raise RuleQueryError(f"search failed: not finished after {int(QRADAR_TIMEOUT)} s")
            await asyncio.sleep(1.0)
        res = await adapter.request(
            "GET", f"/api/ariel/searches/{sid}/results", headers={"Range": f"items=0-{limit - 1}"}
        )
        if res.status_code >= 400:
            raise RuleQueryError(f"search failed: {adapter.error(res)}")
        return list(res.json().get("events") or [])
    finally:
        try:  # frees (or cancels) the search
            await adapter.request("DELETE", f"/api/ariel/searches/{sid}")
        except ConnectorError:
            pass


async def qradar_run(
    adapter: Any, where: str, start: datetime, end: datetime
) -> list[dict[str, Any]]:
    return await qradar_ariel(adapter, qradar_aql(where, start, end))


async def qradar_probe(adapter: Any) -> dict[str, int]:
    rows = await qradar_ariel(
        adapter,
        "SELECT LOGSOURCETYPENAME(devicetype) AS t, COUNT(*) AS n FROM events "
        "GROUP BY devicetype LAST 60 MINUTES",
        limit=500,
    )
    needs = {"windows": 0, "any": 0}
    for r in rows:
        n = int(r.get("n") or 0)
        needs["any"] += n
        if "windows" in str(r.get("t") or "").lower():
            needs["windows"] += n
    auth = await qradar_ariel(
        adapter,
        "SELECT COUNT(*) AS n FROM events WHERE HIGHLEVELCATEGORY(category) = 3000 LAST 60 MINUTES",
        limit=1,
    )
    needs["auth"] = int((auth[0] if auth else {}).get("n") or 0)
    return needs


# --------------------------------------------------------------------------- hit -> alert

FIELDS = {
    "elastic": {
        "time": ("@timestamp",),
        "host": ("host.name", "host.hostname", "agent.name"),
        "user": ("user.name", "winlog.event_data.TargetUserName"),
        "src": ("source.ip",),
        "dst": ("destination.ip",),
        "process": ("process.executable", "process.name"),
    },
    "splunk": {
        "time": ("_time",),
        "host": ("host", "ComputerName", "Computer", "dest"),
        "user": ("user", "User", "TargetUserName", "SubjectUserName"),
        "src": ("src_ip", "src", "IpAddress", "SourceIp"),
        "dst": ("dest_ip", "DestinationIp"),
        "process": ("Image", "process", "NewProcessName"),
    },
    "sentinel": {
        "time": ("TimeGenerated",),
        "host": ("Computer", "DvcHostname", "Dvc"),
        "user": ("Account", "TargetUsername", "ActorUsername", "TargetUserName", "SubjectUserName"),
        "src": ("SrcIpAddr", "IpAddress"),
        "dst": ("DstIpAddr",),
        "process": ("TargetProcessName", "NewProcessName", "Process"),
    },
    "qradar": {
        "time": ("starttime",),
        "host": ("logsource",),
        "user": ("username",),
        "src": ("sourceip",),
        "dst": ("destinationip",),
        "process": (),
    },
}


def _get(row: dict[str, Any], path: str) -> Any:
    if path in row:
        return row[path]
    return cm.dotted(row, path)


def _first(row: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for k in keys:
        v = _get(row, k)
        if isinstance(v, list):
            v = v[0] if v else None
        if v not in (None, "", "-", "N/A", "0.0.0.0"):  # noqa: S104 (QRadar's "no address")
            return str(v)[:255]
    return None


def _time(vendor: str, row: dict[str, Any]) -> tuple[datetime, bool]:
    raw = _first(row, FIELDS[vendor]["time"])
    if raw is not None:
        if vendor == "qradar" or raw.isdigit():
            try:
                return datetime.fromtimestamp(int(float(raw)) / 1000, UTC), True
            except (ValueError, OverflowError):
                pass
        if vendor == "splunk":
            try:
                return datetime.fromtimestamp(float(raw), UTC), True
            except ValueError:
                pass
        parsed = cm.parse_iso(raw)
        if parsed:
            return parsed, True
    return datetime.now(UTC), False


def row_ref(vendor: str, row: dict[str, Any], index: str | None = None) -> str:
    if vendor == "elastic" and row.get("_id"):
        return f"{row.get('_index') or index}/{row['_id']}"[:512]
    if vendor == "splunk" and row.get("_cd") and row.get("_bkt"):
        return f"{row['_bkt']}:{row['_cd']}"[:512]
    return _ref(row)


def canonical(vendor: str, product: str, row: dict[str, Any], ref: str) -> CanonicalAlert:
    f = FIELDS[vendor]
    src = row.get("_source") if vendor == "elastic" else row
    src = src if isinstance(src, dict) else {}
    when, reliable = _time(vendor, src)
    host, user = _first(src, f["host"]), _first(src, f["user"])
    entities: list[dict[str, str]] = []
    if host:
        entities.append({"type": "host", "value": host})
    if user:
        entities.append({"type": "user", "value": user})
    for key in ("src", "dst"):
        ip = _first(src, f[key])
        if ip:
            entities.append({"type": "ip", "value": ip})
    proc = _first(src, f["process"]) if f["process"] else None
    if proc:
        entities.append({"type": "process", "value": proc})
    raw = json.loads(json.dumps(src, default=str))
    text = json.dumps(raw)
    truncated = len(text) > 60_000
    if truncated:
        raw = {"_truncated": text[:60_000]}
    return CanonicalAlert(
        source_vendor=vendor,
        source_product=product,
        source_event_id=ref,
        source_ref=ref,
        source_alert_id=None,
        event_time=when,
        event_time_raw=_first(src, f["time"]),
        severity="medium",
        source_severity="event",
        source_level=None,
        title="",
        rule_id=None,
        rule_groups=[],
        category="detection_rule",
        signals=[],
        mitre_techniques=[],
        mitre_tactics=[],
        entities=entities,
        asset=host,
        raw=raw,
        raw_truncated=truncated,
        extra={"timestamp_reliable": reliable},
    )
