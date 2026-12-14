"""VEXORA analytics: correlation and anomaly detections that work on any supported SIEM.

Rules are written once against *normalised event classes* (e.g. ``auth_failure``) and
*logical fields* (``src_ip``, ``user``, ``host``). Each SIEM gets a documented mapping:

| SIEM      | event classes come from                         | fields                     |
|-----------|-------------------------------------------------|----------------------------|
| Wazuh     | `rule.groups` (authentication_failed / _success) | data.srcip, data.dstuser   |
| Elastic   | ECS `event.category` + `event.outcome`           | source.ip, user.name       |
| Splunk    | CIM Authentication tags (`tag=authentication`)   | src, user, dest            |
| Sentinel  | ASIM `imAuthentication` (`EventResult`)          | SrcIpAddr, TargetUsername  |
| QRadar    | Authentication high-level category (3000)        | sourceip, username         |

The SIEM aggregates (counts, distinct counts, first/last time per group); VEXORA only
receives the grouped rows. Anomaly analytics keep their baseline in VEXORA, learned from
their own cycles, so they never run long historical queries against the SIEM.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.integrations.connectors.base import CanonicalAlert, ConnectorError
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection.models import (
    AnalyticBaseline,
    AnalyticRule,
    DetectionHit,
    DetectionRun,
)

log = logging.getLogger(__name__)
PACK_VERSION = 2
MAX_GROUPS = 500
LEVEL_TO_SEVERITY = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}

# --------------------------------------------------------------------------- mappings

_QR_AUTH = "HIGHLEVELCATEGORY(category) = 3000"
CLASSES: dict[str, dict[str, str]] = {
    "wazuh": {
        "auth_failure": "rule.groups:(authentication_failed OR authentication_failures)",
        "auth_success": "rule.groups:authentication_success",
    },
    "elastic": {
        "auth_failure": "event.category:authentication AND event.outcome:failure",
        "auth_success": "event.category:authentication AND event.outcome:success",
    },
    "splunk": {
        "auth_failure": "tag=authentication action=failure",
        "auth_success": "tag=authentication action=success",
    },
    "sentinel": {
        "auth_failure": 'imAuthentication | where EventResult == "Failure"',
        "auth_success": 'imAuthentication | where EventResult == "Success"',
    },
    "qradar": {  # Authentication high-level category; low-level names carry the outcome
        "auth_failure": f"{_QR_AUTH} AND (CATEGORYNAME(category) ILIKE '%fail%')",
        "auth_success": f"{_QR_AUTH} AND (CATEGORYNAME(category) ILIKE '%succe%')",
    },
}
# logical field -> vendor field (QRadar: (select expression, group expression))
FIELDS: dict[str, dict[str, Any]] = {
    "wazuh": {"src_ip": "data.srcip", "user": "data.dstuser", "host": "agent.name"},
    "elastic": {"src_ip": "source.ip", "user": "user.name", "host": "host.name"},
    "splunk": {"src_ip": "src", "user": "user", "host": "dest"},
    "sentinel": {"src_ip": "SrcIpAddr", "user": "TargetUsername", "host": "Dvc"},
    "qradar": {
        "src_ip": ("sourceip", "sourceip"),
        "user": ("username", "username"),
        "host": ("LOGSOURCENAME(logsourceid)", "logsourceid"),
    },
}
ENTITY = {"src_ip": "ip", "user": "user", "host": "host"}
NEED = "auth"  # data-availability key all current analytics require


# --------------------------------------------------------------------------- the pack

PACK: list[dict[str, Any]] = [
    {
        "key": "vx-auth-bruteforce-source",
        "title": "Brute force from one source",
        "description": "Many failed authentications from the same source address in a short "
        "time. Usually password guessing against one or more accounts.",
        "kind": "event_count",
        "level": "high",
        "techniques": ["T1110", "T1110.001"],
        "tactics": ["credential-access"],
        "definition": {"events": ["auth_failure"], "group_by": ["src_ip"]},
        "defaults": {"threshold": 10, "timespan_minutes": 10},
        "false_positives": [
            "A misconfigured service retrying an expired password",
            "Vulnerability scanners with credentialed checks",
        ],
        "guidance": [
            "Check whether any authentication from this source succeeded afterwards.",
            "Identify the targeted accounts and reset any that may be compromised.",
            "Block or rate-limit the source at the firewall if it is external and unexpected.",
        ],
    },
    {
        "key": "vx-auth-bruteforce-account",
        "title": "Repeated failed logins for one account",
        "description": "Many failed authentications for the same account, possibly from "
        "several sources (distributed guessing).",
        "kind": "event_count",
        "level": "medium",
        "techniques": ["T1110"],
        "tactics": ["credential-access"],
        "definition": {"events": ["auth_failure"], "group_by": ["user"]},
        "defaults": {"threshold": 15, "timespan_minutes": 10},
        "false_positives": ["A user with a saved wrong password on a device"],
        "guidance": [
            "Contact the account owner to confirm whether they were trying to sign in.",
            "Review the source addresses of the failures.",
            "Consider temporarily locking the account and enforcing MFA.",
        ],
    },
    {
        "key": "vx-auth-password-spray",
        "title": "Password spraying from one source",
        "description": "One source fails to authenticate as many different accounts in a "
        "short time: a few common passwords tried against many users.",
        "kind": "value_count",
        "level": "high",
        "techniques": ["T1110.003"],
        "tactics": ["credential-access"],
        "definition": {"events": ["auth_failure"], "group_by": ["src_ip"], "field": "user"},
        "defaults": {"threshold": 5, "timespan_minutes": 15},
        "false_positives": ["Shared jump hosts or VPN concentrators (many users, one address)"],
        "guidance": [
            "List the targeted accounts; check for any successful login from the same source.",
            "Block the source and reset passwords of targeted accounts that use weak passwords.",
        ],
    },
    {
        "key": "vx-auth-success-after-failures",
        "title": "Successful login after repeated failures",
        "description": "A source failed to authenticate several times and then succeeded: "
        "brute force or password guessing that may have worked.",
        "kind": "temporal_ordered",
        "level": "critical",
        "techniques": ["T1110", "T1078"],
        "tactics": ["credential-access", "initial-access"],
        "definition": {"events": ["auth_failure", "auth_success"], "group_by": ["src_ip"]},
        "defaults": {"threshold": 5, "timespan_minutes": 15},
        "false_positives": ["A user who mistyped the password several times"],
        "guidance": [
            "Treat the account as possibly compromised: confirm with the owner immediately.",
            "Review what the session did after the successful login (commands, data access).",
            "Reset the password, revoke sessions and enforce MFA if the login was not legitimate.",
        ],
    },
    {
        "key": "vx-auth-user-many-sources",
        "title": "One account logging in from many sources",
        "description": "Successful authentications for the same account from many different "
        "source addresses: shared or stolen credentials.",
        "kind": "value_count",
        "level": "medium",
        "techniques": ["T1078"],
        "tactics": ["initial-access", "persistence"],
        "definition": {"events": ["auth_success"], "group_by": ["user"], "field": "src_ip"},
        "defaults": {"threshold": 5, "timespan_minutes": 60},
        "false_positives": [
            "Service accounts used by many servers",
            "Mobile users changing networks",
        ],
        "guidance": [
            "Check whether this is a service account; if not, confirm the sources with the owner.",
            "Look for logins from unexpected countries or networks among the sources.",
        ],
    },
    {
        "key": "vx-auth-new-source-for-user",
        "title": "Successful login from a new source for this account",
        "description": "An account authenticated from a source address it has not used "
        "during the learning period.",
        "kind": "novelty",
        "level": "low",
        "techniques": ["T1078"],
        "tactics": ["initial-access"],
        "definition": {"events": ["auth_success"], "group_by": ["user", "src_ip"]},
        "defaults": {"learning_days": 7},
        "false_positives": ["Travel, new devices, DHCP address changes"],
        "guidance": [
            "Confirm with the account owner if the account is privileged.",
            "Correlate with other alerts for the same account or source.",
        ],
    },
    {
        "key": "vx-auth-failure-spike-host",
        "title": "Spike in failed logins on a host",
        "description": "Failed authentications on a host in the last hour are far above "
        "that host's learned hourly baseline.",
        "kind": "spike",
        "level": "medium",
        "techniques": ["T1110"],
        "tactics": ["credential-access"],
        "definition": {"events": ["auth_failure"], "group_by": ["host"]},
        "defaults": {"learning_days": 7, "factor": 3.0, "min_count": 20},
        "false_positives": ["Password policy changes or mass password expiry"],
        "guidance": [
            "Find the sources and accounts behind the spike (see the brute-force analytics).",
            "Check whether the host is exposed to the internet unexpectedly.",
        ],
    },
]
# Noise analytics: run on VEXORA's own alerts (no SIEM query) and only *recommend* tuning.
# They never close or suppress anything themselves; see tuning.py.
NOISE_PACK: list[dict[str, Any]] = [
    {
        "key": "vx-noise-alert-flood",
        "title": "Alert flood: one rule on one asset",
        "description": "The same detection rule fires many times on the same asset in a short "
        "time. Usually a misconfigured service, a scheduled job or a rule that is too broad; "
        "sometimes an ongoing attack.",
        "kind": "noise",
        "level": "low",
        "techniques": [],
        "tactics": [],
        "definition": {"check": "alert_flood", "events": [], "group_by": ["rule_id", "asset"]},
        "defaults": {"min_alerts": 50, "window_hours": 1},
        "enabled": True,
        "false_positives": ["A real attack in progress (brute force, scanning) also floods"],
        "guidance": [
            "Open a few of the alerts: if the activity is expected, apply the suggested pattern "
            "so new alerts are closed automatically (critical alerts never are).",
            "If the rule is too broad, tune it at the source (raise its level or add an "
            "exception) instead.",
            "If it is an attack, escalate one alert to an incident and dismiss the suggestion.",
        ],
    },
    {
        "key": "vx-noise-repeated-fp",
        "title": "Repeatedly closed as false positive",
        "description": "Alerts of the same rule on the same asset keep being closed as false "
        "positive by analysts or AI triage, and almost never as a real issue.",
        "kind": "noise",
        "level": "low",
        "techniques": [],
        "tactics": [],
        "definition": {"check": "repeated_fp", "events": [], "group_by": ["rule_id", "asset"]},
        "defaults": {"min_closed": 5, "days": 7, "fp_ratio": 0.9},
        "enabled": True,
        "false_positives": ["Analysts closing alerts as false positive without investigating"],
        "guidance": [
            "Check the closing reasons of a few alerts; if they agree, apply the suggested "
            "false-positive pattern (it expires after 30 days unless renewed).",
            "For a VEXORA analytic, prefer an exclusion on the analytic itself.",
        ],
    },
    {
        "key": "vx-noise-noisy-rule",
        "title": "Noisy rule with little value",
        "description": "A detection rule produces many alerts and nearly all of them end below "
        "the triage threshold, matched by a false-positive pattern, or closed as false "
        "positive.",
        "kind": "noise",
        "level": "low",
        "techniques": [],
        "tactics": [],
        "definition": {"check": "noisy_rule", "events": [], "group_by": ["rule_id"]},
        "defaults": {"min_alerts": 100, "window_hours": 24, "fp_ratio": 0.95},
        "enabled": True,
        "false_positives": ["Low-severity audit rules that are kept on purpose for hunting"],
        "guidance": [
            "Tune the rule where it lives: the SIEM rule level or exceptions, the Sigma rule "
            "(copy it and narrow it), or the VEXORA analytic threshold and exclusions.",
            "If the rule is kept on purpose for search and hunting, dismiss the suggestion.",
        ],
    },
]
TUNABLE: dict[str, tuple[float, float]] = {
    "threshold": (2, 10000),
    "timespan_minutes": (1, 1440),
    "learning_days": (1, 60),
    "factor": (1.0, 20.0),
    "min_count": (1, 100000),
    "min_alerts": (5, 100000),
    "window_hours": (1, 168),
    "min_closed": (2, 1000),
    "days": (1, 90),
    "fp_ratio": (0.5, 1.0),
}
# --------------------------------------------------------------------------- exclusions
# Per-analytic allowlist on the grouping fields (false-positive reduction), kept in
# params["exclude"]: {"src_ip": ["10.0.0.0/8", "192.0.2.7"], "user": ["svc_*"], "host": [...]}.
EXCLUDABLE = ("src_ip", "user", "host")
MAX_EXCLUSIONS = 200
# values that carry no identity: a finding on them cannot be acted on
PLACEHOLDERS = {"", "-", "n/a", "na", "none", "null", "(null)", "unknown", "unset", "?"}


def effective(rule: AnalyticRule) -> dict[str, Any]:
    params = {k: v for k, v in (rule.params or {}).items() if k != "exclude"}
    return {**(rule.definition.get("defaults") or {}), **params}


def exclusions(rule: AnalyticRule) -> dict[str, list[str]]:
    ex = (rule.params or {}).get("exclude") or {}
    return {k: list(v) for k, v in ex.items() if k in EXCLUDABLE and v}


def validate_exclusion(field: str, value: str) -> str | None:
    """Problem with one exclusion value, or None."""
    v = value.strip()
    if not v or len(v) > 255:
        return f"{field}: empty or too long value"
    if field == "src_ip":
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            return f"src_ip: '{v}' is not an IP address or CIDR range"
    elif v.strip("*") == "":
        return f"{field}: '{v}' would exclude everything"
    return None


def _excluded_value(field: str, value: str, patterns: list[str]) -> bool:
    if field == "src_ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return value in patterns
        return any(ip in ipaddress.ip_network(p, strict=False) for p in patterns)
    v = value.lower()
    return any(fnmatch.fnmatchcase(v, p.lower()) for p in patterns)


def skip_reason(rule: AnalyticRule, g: Group) -> str | None:
    """Why a finding is not alerted: "placeholder" (no usable entity) or "excluded"."""
    for k in rule.definition.get("group_by") or []:
        if str(g.values.get(k) or "").strip().lower() in PLACEHOLDERS:
            return "placeholder"
    for field, patterns in exclusions(rule).items():
        v = g.values.get(field)
        if v and _excluded_value(field, str(v), patterns):
            return "excluded"
    return None


async def sync_pack(db: AsyncSession) -> dict[str, int]:
    """Upsert the built-in analytics; keeps enable state and tuned parameters."""
    now = utcnow()
    for p in [*PACK, *NOISE_PACK]:
        row = {
            "id": uuid.uuid4(),
            "key": p["key"],
            "title": p["title"],
            "description": p["description"],
            "kind": p["kind"],
            "level": p["level"],
            "techniques": p["techniques"],
            "tactics": p["tactics"],
            "definition": {**p["definition"], "defaults": p["defaults"]},
            "guidance": p["guidance"],
            "false_positives": p["false_positives"],
            "pack_version": PACK_VERSION,
            "updated_at": now,
            "params": {},
            "enabled": bool(p.get("enabled", False)),
        }
        stmt = insert(AnalyticRule).values(row)
        keep = {"id", "key", "params", "enabled"}
        await db.execute(
            stmt.on_conflict_do_update(
                constraint="uq_analytic_rules_key",
                set_={k: getattr(stmt.excluded, k) for k in row if k not in keep},
            )
        )
    await db.commit()
    return {"analytics": len(PACK), "noise": len(NOISE_PACK)}


# --------------------------------------------------------------------------- aggregation


@dataclass
class Group:
    values: dict[str, str]
    n: int
    dc: int | None
    tmin: datetime | None
    tmax: datetime | None

    @property
    def key(self) -> str:
        return "|".join(f"{k}={self.values.get(k, '')}" for k in sorted(self.values))


def _ts(v: Any) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, int | float) or (isinstance(v, str) and v.replace(".", "", 1).isdigit()):
        x = float(v)
        return datetime.fromtimestamp(x / 1000 if x > 1e11 else x, UTC)
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def _splunk_index(cfg: Any) -> str:
    from vexora.threat_intelligence.detection.executors import splunk_index_clause

    return splunk_index_clause(cfg.detection_index)


async def aggregate(
    vendor: str,
    adapter: Any,
    cfg: Any,
    index: str,
    cls: str,
    group_by: list[str],
    value_field: str | None,
    start: datetime,
    end: datetime,
    min_count: int,
) -> list[Group]:
    """Grouped counts for one event class in (start, end]; groups with n >= min_count."""
    from vexora.threat_intelligence.detection import executors

    q, fmap = CLASSES[vendor][cls], FIELDS[vendor]
    out: list[Group] = []
    if vendor in ("wazuh", "elastic"):
        tf = cfg.time_field
        aggs: dict[str, Any] = {"tmin": {"min": {"field": tf}}, "tmax": {"max": {"field": tf}}}
        if value_field:
            aggs["dc"] = {"cardinality": {"field": fmap[value_field]}}
        body = {
            "size": 0,
            "timeout": "20s",
            "track_total_hits": False,
            "query": {
                "bool": {
                    "filter": [
                        {"query_string": {"query": q, "default_operator": "AND"}},
                        {
                            "range": {
                                tf: {
                                    "gt": int(start.timestamp() * 1000),
                                    "lte": int(end.timestamp() * 1000),
                                    "format": "epoch_millis",
                                }
                            }
                        },
                    ]
                }
            },
            "aggs": {
                "g": {
                    "composite": {
                        "size": MAX_GROUPS,
                        "sources": [
                            {f"f{i}": {"terms": {"field": fmap[g]}}} for i, g in enumerate(group_by)
                        ],
                    },
                    "aggs": aggs,
                }
            },
        }
        r = await adapter.request(
            "POST",
            f"/{index}/_search",
            json=body,
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        if r.status_code >= 400:
            raise executors.RuleQueryError(f"search failed: {adapter.error(r)}")
        data = r.json()
        if data.get("timed_out"):
            raise executors.RuleQueryError("search failed: timed out (20 s)")
        for b in ((data.get("aggregations") or {}).get("g") or {}).get("buckets") or []:
            if b.get("doc_count", 0) < min_count:
                continue
            out.append(
                Group(
                    {g: str(b["key"][f"f{i}"]) for i, g in enumerate(group_by)},
                    int(b["doc_count"]),
                    int(b["dc"]["value"]) if "dc" in b else None,
                    _ts((b.get("tmin") or {}).get("value")),
                    _ts((b.get("tmax") or {}).get("value")),
                )
            )
        return out
    if vendor == "splunk":
        by = " ".join(fmap[g] for g in group_by)
        dc = f" dc({fmap[value_field]}) AS dc" if value_field else ""
        search = (
            f"search {_splunk_index(cfg)} earliest={int(start.timestamp())} "
            f"latest={int(end.timestamp())} {q} "
            f"| stats count AS n{dc} min(_time) AS tmin max(_time) AS tmax by {by} "
            f"| where n>={int(min_count)} | head {MAX_GROUPS}"
        )
        try:
            rows = await adapter._export(search, max_time=executors.SPLUNK_MAX_TIME)
        except ConnectorError as exc:
            if str(exc).startswith("search failed"):
                raise executors.RuleQueryError(str(exc)) from exc
            raise
        for row in rows:
            out.append(
                Group(
                    {g: str(row.get(fmap[g]) or "") for g in group_by},
                    int(float(row.get("n") or 0)),
                    int(float(row["dc"])) if value_field and row.get("dc") is not None else None,
                    _ts(row.get("tmin")),
                    _ts(row.get("tmax")),
                )
            )
        return out
    if vendor == "sentinel":
        by = ", ".join(fmap[g] for g in group_by)
        dc = f", dc=dcount({fmap[value_field]})" if value_field else ""
        kql = (
            f"{q} | summarize n=count(){dc}, tmin=min(TimeGenerated), tmax=max(TimeGenerated) "
            f"by {by} | where n >= {int(min_count)} | take {MAX_GROUPS}"
        )
        rows = await executors.sentinel_run(adapter, kql, start, end)
        for row in rows:
            out.append(
                Group(
                    {g: str(row.get(fmap[g]) or "") for g in group_by},
                    int(row.get("n") or 0),
                    int(row["dc"]) if value_field and row.get("dc") is not None else None,
                    _ts(row.get("tmin")),
                    _ts(row.get("tmax")),
                )
            )
        return out
    if vendor == "qradar":
        sels = ", ".join(f"{fmap[g][0]} AS g{i}" for i, g in enumerate(group_by))
        groups = ", ".join(fmap[g][1] for g in group_by)
        dc = f", UNIQUECOUNT({fmap[value_field][1]}) AS dc" if value_field else ""
        lo, hi = int(start.timestamp() * 1000), int(end.timestamp() * 1000)
        minutes = max(1, int((end - start).total_seconds() // 60) + 5)
        aql = (
            f"SELECT {sels}, COUNT(*) AS n{dc}, MIN(starttime) AS tmin, MAX(starttime) AS tmax "  # noqa: S608
            f"FROM events WHERE ({q}) AND starttime > {lo} AND starttime <= {hi} "
            f"GROUP BY {groups} HAVING n >= {int(min_count)} LAST {minutes} MINUTES"
        )
        rows = await executors.qradar_ariel(adapter, aql, limit=MAX_GROUPS)
        for row in rows:
            out.append(
                Group(
                    {g: str(row.get(f"g{i}") or "") for i, g in enumerate(group_by)},
                    int(row.get("n") or 0),
                    int(row["dc"]) if value_field and row.get("dc") is not None else None,
                    _ts(row.get("tmin")),
                    _ts(row.get("tmax")),
                )
            )
        return out
    raise ValueError(vendor)


# --------------------------------------------------------------------------- evaluation


@dataclass
class Finding:
    group: Group
    detail: dict[str, Any]
    ref: str  # suppression / dedup key


async def _baseline_started(
    db: AsyncSession, rule: AnalyticRule, cid: uuid.UUID, now: datetime
) -> datetime:
    meta = await db.get(AnalyticBaseline, (rule.id, cid, "meta", "started"))
    if meta is None:
        meta = AnalyticBaseline(
            rule_id=rule.id,
            connector_id=cid,
            kind="meta",
            key="started",
            count=0,
            first_seen=now,
            last_seen=now,
        )
        db.add(meta)
    meta.last_seen = now
    return meta.first_seen


async def evaluate(
    db: AsyncSession,
    rule: AnalyticRule,
    vendor: str,
    adapter: Any,
    cfg: Any,
    index: str,
    cid: uuid.UUID,
    end: datetime,
    since: datetime | None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Findings for one analytic on one connector, plus state (e.g. learning progress)."""
    d, p = rule.definition, effective(rule)
    events, group_by = d["events"], d["group_by"]
    info: dict[str, Any] = {}
    if rule.kind in ("event_count", "value_count", "temporal_ordered"):
        span = timedelta(minutes=int(p["timespan_minutes"]))
        start, thr = end - span, int(p["threshold"])
        bucket = int(end.timestamp() // max(span.total_seconds(), 1800))
        if rule.kind == "event_count":
            groups = await aggregate(
                vendor, adapter, cfg, index, events[0], group_by, None, start, end, thr
            )
            window = int(p["timespan_minutes"])
            return [
                Finding(
                    g,
                    {"count": g.n, "threshold": thr, "window_minutes": window},
                    f"{g.key}@{bucket}",
                )
                for g in groups
            ], info
        if rule.kind == "value_count":
            groups = await aggregate(
                vendor, adapter, cfg, index, events[0], group_by, d["field"], start, end, thr
            )
            return [
                Finding(
                    g,
                    {
                        "distinct": g.dc,
                        "field": d["field"],
                        "events": g.n,
                        "threshold": thr,
                        "window_minutes": int(p["timespan_minutes"]),
                    },
                    f"{g.key}@{bucket}",
                )
                for g in groups
                if (g.dc or 0) >= thr
            ], info
        fails = await aggregate(
            vendor, adapter, cfg, index, events[0], group_by, None, start, end, thr
        )
        if not fails:
            return [], info
        succ = {
            g.key: g
            for g in await aggregate(
                vendor, adapter, cfg, index, events[1], group_by, None, start, end, 1
            )
        }
        out = []
        for f in fails:
            s = succ.get(f.key)
            if s and s.tmax and f.tmin and s.tmax > f.tmin:
                out.append(
                    Finding(
                        s,
                        {
                            "failures": f.n,
                            "successes": s.n,
                            "first_failure": f.tmin.isoformat(),
                            "last_success": s.tmax.isoformat(),
                            "threshold": thr,
                            "window_minutes": int(p["timespan_minutes"]),
                        },
                        f"{f.key}@{bucket}",
                    )
                )
        return out, info

    learning = timedelta(days=int(p["learning_days"]))
    started = await _baseline_started(db, rule, cid, end)
    learned = end - started >= learning
    info["learning_until"] = (started + learning).isoformat()
    info["learning"] = not learned
    if rule.kind == "novelty":
        start = max(since or end - timedelta(hours=1), end - timedelta(hours=6))
        groups = await aggregate(
            vendor, adapter, cfg, index, events[0], group_by, None, start, end, 1
        )
        out = []
        for g in groups:
            if any(not g.values.get(k) for k in group_by):
                continue
            known = await db.get(AnalyticBaseline, (rule.id, cid, "pair", g.key[:600]))
            if known is None and learned:
                out.append(
                    Finding(g, {"events": g.n, "learning_days": int(p["learning_days"])}, g.key)
                )
            stmt = insert(AnalyticBaseline).values(
                rule_id=rule.id,
                connector_id=cid,
                kind="pair",
                key=g.key[:600],
                count=g.n,
                first_seen=end,
                last_seen=end,
            )
            await db.execute(
                stmt.on_conflict_do_update(
                    index_elements=["rule_id", "connector_id", "kind", "key"],
                    set_={"count": AnalyticBaseline.count + g.n, "last_seen": end},
                )
            )
        return out, info
    if rule.kind == "spike":
        start = end - timedelta(hours=1)
        groups = await aggregate(
            vendor, adapter, cfg, index, events[0], group_by, None, start, end, 1
        )
        hour = end.replace(minute=0, second=0, microsecond=0)
        hours = max(
            1, min(int((hour - started).total_seconds() // 3600), int(p["learning_days"]) * 24)
        )
        out = []
        for g in groups:
            rows = (
                await db.scalars(
                    select(AnalyticBaseline.count).where(
                        AnalyticBaseline.rule_id == rule.id,
                        AnalyticBaseline.connector_id == cid,
                        AnalyticBaseline.kind == "hour",
                        AnalyticBaseline.key.like(f"{g.key}@%"),
                        AnalyticBaseline.first_seen
                        >= hour - timedelta(days=int(p["learning_days"])),
                        AnalyticBaseline.first_seen < hour,
                    )
                )
            ).all()
            samples = list(rows) + [0] * max(
                0, hours - len(rows)
            )  # hours without events count as 0
            mean = sum(samples) / len(samples)
            std = math.sqrt(sum((x - mean) ** 2 for x in samples) / len(samples))
            limit = max(float(p["min_count"]), mean + float(p["factor"]) * std)
            if learned and g.n >= limit:
                out.append(
                    Finding(
                        g,
                        {
                            "count_last_hour": g.n,
                            "baseline_mean": round(mean, 2),
                            "baseline_std": round(std, 2),
                            "limit": round(limit, 2),
                        },
                        f"{g.key}@{int(hour.timestamp())}",
                    )
                )
            stmt = insert(AnalyticBaseline).values(
                rule_id=rule.id,
                connector_id=cid,
                kind="hour",
                key=f"{g.key}@{hour.isoformat()}"[:600],
                count=g.n,
                first_seen=hour,
                last_seen=end,
            )
            await db.execute(
                stmt.on_conflict_do_update(
                    index_elements=["rule_id", "connector_id", "kind", "key"],
                    set_={"count": func.greatest(AnalyticBaseline.count, g.n), "last_seen": end},
                )
            )
        return out, info
    raise ValueError(rule.kind)


def _describe(g: Group) -> str:
    labels = {"src_ip": "source", "user": "account", "host": "host"}
    return ", ".join(f"{labels.get(k, k)} {v}" for k, v in g.values.items() if v)


async def raise_alert(
    db: AsyncSession,
    c: Any,
    cfg: Any,
    rule: AnalyticRule,
    f: Finding,
    budget: dict[str, int],
) -> uuid.UUID | None:
    """Create the alert for a finding unless the same group alerted recently (suppression)."""
    from vexora.ai_intelligence.orchestration import engine
    from vexora.integrations.connectors.service import SEVERITY_RANK, _trigger
    from vexora.threat_intelligence.detection.runner import DETECTION_ACTOR

    ref = f.ref[:512]
    exists = await db.scalar(
        select(DetectionHit.id).where(
            DetectionHit.rule_kind == "analytic",
            DetectionHit.rule_id == rule.id,
            DetectionHit.connector_id == c.id,
            DetectionHit.source_ref == ref,
        )
    )
    if exists:
        return None
    severity = LEVEL_TO_SEVERITY.get(rule.level, "medium")
    entities = [
        {"type": ENTITY[k], "value": v} for k, v in f.group.values.items() if v and k in ENTITY
    ]
    when = f.group.tmax or utcnow()
    title = f"{rule.title}: {_describe(f.group)}"[:500]
    a = CanonicalAlert(
        source_vendor=c.vendor,
        source_product=c.product,
        source_event_id=f"analytic:{rule.key}:{ref}"[:256],
        source_ref=f"analytic:{rule.key}:{ref}"[:512],
        source_alert_id=None,
        event_time=when,
        event_time_raw=when.isoformat(),
        severity=severity,
        source_severity=f"analytic {rule.level}",
        source_level=None,
        title=title,
        rule_id=f"vexora:{rule.key}"[:64],
        rule_groups=["vexora-analytic", rule.kind],
        category="authentication",
        signals=[],
        mitre_techniques=list(rule.techniques),
        mitre_tactics=list(rule.tactics),
        entities=entities,
        asset=f.group.values.get("host") or None,
        raw={
            "_vexora_analytic": {
                "key": rule.key,
                "title": rule.title,
                "kind": rule.kind,
                "group": f.group.values,
                **f.detail,
                "guidance": rule.guidance,
                "author": "VEXORA",
            }
        },
    )
    values = {k: v for k, v in a.__dict__.items() if k != "extra"}
    res = await db.execute(
        insert(Alert)
        .values(id=uuid.uuid4(), connector_id=c.id, status="new", **values)
        .on_conflict_do_nothing(constraint="uq_alerts_source_event")
        .returning(Alert.id)
    )
    alert_id = res.scalar_one_or_none()
    await db.execute(
        insert(DetectionHit)
        .values(
            id=uuid.uuid4(),
            rule_kind="analytic",
            rule_id=rule.id,
            rule_title=rule.title[:300],
            rule_author="VEXORA",
            rule_level=rule.level,
            connector_id=c.id,
            source_ref=ref,
            alert_id=alert_id,
            event_time=when,
            created_alert=alert_id is not None,
        )
        .on_conflict_do_nothing(constraint="uq_detection_hits_event")
    )
    threshold = SEVERITY_RANK.get(cfg.orchestrate_min_severity, 99)
    if alert_id and SEVERITY_RANK[severity] >= threshold and budget["runs"] > 0:
        run, _ = await engine.create_run(
            db,
            _trigger(a),
            trigger_type="event",
            actor=DETECTION_ACTOR,
            idempotency_key=f"alert:{alert_id}",
        )
        alert = await db.get(Alert, alert_id)
        alert.orchestration_run_id = run.id  # type: ignore[union-attr]
        budget["runs"] -= 1
    return alert_id


async def run_connector(
    db: AsyncSession,
    c: Any,
    adapter: Any,
    cfg: Any,
    vendor: str,
    index: str,
    needs: dict[str, Any],
    end: datetime,
    budget: dict[str, int],
    summary: dict[str, Any],
) -> list[uuid.UUID]:
    """Run every enabled analytic on one connector; returns new alert ids."""
    from vexora.integrations.connectors import tls
    from vexora.threat_intelligence.detection import executors
    from vexora.threat_intelligence.detection.runner import (
        MAX_CONSECUTIVE_ERRORS,
        _auto_disable_analytic,
    )

    rules = (
        await db.scalars(
            select(AnalyticRule).where(AnalyticRule.enabled.is_(True), AnalyticRule.kind != "noise")
        )
    ).all()
    new_ids: list[uuid.UUID] = []
    for rule in rules:
        st = await db.get(DetectionRun, ("analytic", rule.id, c.id))
        if st is None:
            st = DetectionRun(
                rule_kind="analytic", rule_id=rule.id, connector_id=c.id, hits_total=0, last_hits=0
            )
            db.add(st)
        if not needs.get(NEED):
            st.last_run_at, st.last_status, st.last_error, st.last_until = (
                utcnow(),
                "no_data",
                None,
                end,
            )
            summary["no_data"] += 1
            await db.commit()
            continue
        try:
            findings, info = await evaluate(
                db, rule, vendor, adapter, cfg, index, c.id, end, st.last_until
            )
        except executors.RuleQueryError as exc:
            st.last_run_at, st.last_status, st.last_error = utcnow(), "error", str(exc)[:500]
            st.consecutive_errors = (st.consecutive_errors or 0) + 1
            summary["errors"] += 1
            if st.consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
                await _auto_disable_analytic(db, rule, st)
            await db.commit()
            continue
        except (ConnectorError, tls.TLSPinMismatch) as exc:
            st.last_run_at, st.last_status, st.last_error = utcnow(), "error", str(exc)[:500]
            summary["errors"] += 1
            summary["aborted"] = str(exc)[:300]
            await db.commit()
            break
        n = 0
        kept = []
        for f in findings:
            why = skip_reason(rule, f.group)
            if why:
                summary[why] = summary.get(why, 0) + 1
            else:
                kept.append(f)
        for f in kept[:50]:
            aid = await raise_alert(db, c, cfg, rule, f, budget)
            if aid:
                new_ids.append(aid)
                n += 1
        summary["rules"] += 1
        summary["hits"] += n
        summary["alerts"] += n
        st.last_run_at, st.last_until, st.consecutive_errors = utcnow(), end, 0
        st.last_status = "learning" if info.get("learning") else "ok"
        st.last_error = (
            f"learning until {info['learning_until'][:16]} UTC" if info.get("learning") else None
        )
        st.last_hits = n
        st.hits_total = (st.hits_total or 0) + n
        if n:
            st.last_hit_at = utcnow()
        await db.commit()
    return new_ids
