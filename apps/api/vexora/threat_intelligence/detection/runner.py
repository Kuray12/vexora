"""Scheduled execution of enabled detection rules against connected SIEMs (read-only).

Every cycle (worker, ~5 min) each enabled, runnable rule is queried over the time
since its previous run, in `_msearch` batches. A match on an event VEXORA already
ingested as an alert is linked to that alert; any other match becomes a new alert
"Sigma: <rule>". Per rule and run at most MAX_ALERTS_PER_RULE matches are processed
(the rule is then flagged noisy). Only one worker runs a cycle (advisory lock).
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.db.base import utcnow
from vexora.db.session import get_engine, get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import tls
from vexora.integrations.connectors.base import ConnectorError, RawEvent
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection import library, sigma
from vexora.threat_intelligence.detection.models import (
    DetectionHit,
    DetectionRule,
    DetectionRun,
    SigmaLibraryRule,
)

log = logging.getLogger(__name__)
LOCK_KEY = 0x5E1C_0001
DETECTION_ACTOR = Actor(user_id=None, label="detection-runner")
BATCH = 5  # searches per _msearch request, executed one at a time (max_concurrent_searches=1)
MAX_CONSECUTIVE_ERRORS = 3  # then the rule is disabled automatically
MAX_ALERTS_PER_RULE = 50
MAX_RULES_PER_CYCLE = 600
MAX_RUNS_PER_CYCLE = 20
FIRST_LOOKBACK = timedelta(hours=1)
MAX_WINDOW = timedelta(hours=6)
OVERLAP = timedelta(minutes=5)
INGEST_LAG = timedelta(seconds=60)
AVAILABILITY_TTL = timedelta(hours=1)
LEVEL_TO_SEVERITY = {
    "informational": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


# --------------------------------------------------------------------------- data availability

NEED_QUERIES = {
    "wazuh": {
        "windows": {"exists": {"field": "data.win.system.eventID"}},
        "windows_sysmon": {
            "match_phrase": {"data.win.system.providerName": "Microsoft-Windows-Sysmon"}
        },
        "linux_auditd": {"exists": {"field": "data.audit.type"}},
        "web": {"exists": {"field": "data.url"}},
        "cloudtrail": {"exists": {"field": "data.aws.eventName"}},
        "any": {"match_all": {}},
    },
    "elastic": {
        "windows": {"exists": {"field": "winlog.channel"}},
        "windows_sysmon": {"match_phrase": {"winlog.provider_name": "Microsoft-Windows-Sysmon"}},
        "web": {"exists": {"field": "url.original"}},
        "linux": {
            "bool": {
                "filter": [
                    {"term": {"host.os.type": "linux"}},
                    {"exists": {"field": "process.executable"}},
                ]
            }
        },
        "cloudtrail": {"term": {"event.dataset": "aws.cloudtrail"}},
        "any": {"match_all": {}},
    },
}
ARCHIVES = "wazuh-archives-*"


VENDOR_KEY = {
    "wazuh": "wazuh",
    "elastic": "elastic",
    "splunk": "splunk",
    "qradar": "qradar",
    "microsoft": "sentinel",
}
LUCENE = ("wazuh", "elastic")
MAX_RULES_SEQUENTIAL = 60  # per cycle for one-query-per-rule SIEMs (Splunk, QRadar, Sentinel)


def vendor_of(c: Connector) -> str | None:
    return VENDOR_KEY.get(c.vendor) if c.kind == "siem" else None


def event_index(c: Connector, cfg: Any, info: dict[str, Any] | None = None) -> str:
    if c.vendor == "elastic":
        return str(getattr(cfg, "detection_index", None) or cfg.index_pattern)
    return str((info or {}).get("index") or getattr(cfg, "index_pattern", "") or "")


async def _count(adapter: Any, index: str, query: dict[str, Any], tf: str, since: datetime) -> int:
    body = {
        "query": {
            "bool": {
                "filter": [
                    query,
                    {
                        "range": {
                            tf: {"gte": int(since.timestamp() * 1000), "format": "epoch_millis"}
                        }
                    },
                ]
            }
        }
    }
    r = await adapter.request(
        "POST",
        f"/{index}/_count",
        json=body,
        params={"ignore_unavailable": "true", "allow_no_indices": "true"},
    )
    if r.status_code == 404:
        return 0
    if r.status_code >= 400:
        raise ConnectorError(f"count failed: {adapter.error(r)}")
    return int(r.json().get("count", 0))


async def probe(adapter: Any, c: Connector, cfg: Any) -> dict[str, Any]:
    """Which kinds of events exist in the last 7 days, and which index rules run on."""
    from vexora.threat_intelligence.detection import executors

    vendor = vendor_of(c)
    since = utcnow() - timedelta(days=7)
    base = {"checked_at": utcnow().isoformat(), "vendor": vendor, "archives": None}
    if vendor == "splunk":
        return {
            **base,
            "index": cfg.detection_index,
            "window_days": 7,
            "needs": await executors.splunk_probe(adapter, cfg),
        }
    if vendor == "qradar":
        return {
            **base,
            "index": "events",
            "window_days": 0,
            "window": "last 60 minutes",
            "needs": await executors.qradar_probe(adapter),
        }
    if vendor == "sentinel":
        needs = await executors.sentinel_probe(
            adapter, [*await _sentinel_tables(), "imAuthentication"]
        )
        needs["auth"] = needs.get("imAuthentication", 0)
        return {**base, "index": "Log Analytics workspace", "window_days": 7, "needs": needs}
    index, archives = event_index(c, cfg), False
    if vendor == "wazuh":
        archives = await _count(adapter, ARCHIVES, {"match_all": {}}, cfg.time_field, since) > 0
        if archives:
            index = ARCHIVES
    needs = {
        need: await _count(adapter, index, q, cfg.time_field, since)
        for need, q in NEED_QUERIES.get(vendor or "", {}).items()
    }
    from vexora.threat_intelligence.detection import analytics

    auth_q = " OR ".join(f"({x})" for x in analytics.CLASSES[vendor or "wazuh"].values())
    needs["auth"] = await _count(
        adapter, index, {"query_string": {"query": auth_q}}, cfg.time_field, since
    )
    return {
        "checked_at": utcnow().isoformat(),
        "vendor": vendor,
        "index": index,
        "archives": archives,
        "window_days": 7,
        "needs": needs,
    }


async def _sentinel_tables() -> list[str]:
    """Tables / ASIM parsers referenced by library rules that can run on Sentinel."""
    async with get_sessionmaker()() as db:
        rows = await db.execute(
            select(SigmaLibraryRule.support["sentinel"]["needs"].astext)
            .where(SigmaLibraryRule.support["sentinel"]["ok"].as_boolean())
            .distinct()
        )
        return [r[0] for r in rows if r[0]]


async def refresh_availability(
    db: AsyncSession, c: Connector, adapter: Any = None
) -> dict[str, Any]:
    cfg = integrations.spec_of(c).config_model.model_validate(c.config)
    own = adapter is None
    adapter = adapter or integrations.build_adapter(c)
    try:
        try:
            info = await probe(adapter, c, cfg)
        except (ConnectorError, tls.TLSPinMismatch) as exc:
            info = {"checked_at": utcnow().isoformat(), "error": str(exc)[:500]}
    finally:
        if own:
            await adapter.aclose()
    c.cursor = {**(c.cursor or {}), "detection_data": info}
    await db.commit()
    return info


# --------------------------------------------------------------------------- rules


class Runnable:
    def __init__(
        self,
        kind: str,
        rid: uuid.UUID,
        uid: str,
        title: str,
        author: str | None,
        level: str | None,
        techniques: list[str],
        tactics: list[str],
        query: str,
        need: str | None,
        url: str | None,
        license: str | None = None,
    ) -> None:
        self.kind, self.id, self.uid, self.title, self.author = kind, rid, uid, title, author
        self.level, self.techniques, self.tactics = level, techniques, tactics
        self.query, self.need, self.url, self.license = query, need, url, license


async def enabled_rules(db: AsyncSession, vendor: str) -> list[Runnable]:
    out: list[Runnable] = []
    lib = (
        await db.scalars(
            select(SigmaLibraryRule).where(
                SigmaLibraryRule.enabled.is_(True), SigmaLibraryRule.removed_upstream.is_(False)
            )
        )
    ).all()
    for r in lib:
        sup = (r.support or {}).get(vendor) or {}
        q = (r.compiled or {}).get(vendor)
        if sup.get("ok") and q:
            out.append(
                Runnable(
                    "library",
                    r.id,
                    r.sigma_id,
                    r.title,
                    r.author,
                    r.level,
                    r.techniques,
                    r.tactics,
                    q,
                    sup.get("needs"),
                    library.rule_url(r.path, r.source),
                    library.manifest(r.source).get("spdx"),
                )
            )
    custom = (
        await db.scalars(
            select(DetectionRule).where(
                DetectionRule.enabled.is_(True), DetectionRule.status == "approved"
            )
        )
    ).all()
    for r in custom:
        try:
            support, compiled = sigma.analyze(r.content)
        except Exception:
            log.warning("approved rule no longer converts", extra={"rule": str(r.id)})
            continue
        if support.get(vendor, {}).get("ok") and compiled.get(vendor):
            out.append(
                Runnable(
                    "custom",
                    r.id,
                    r.rule_uid or str(r.id),
                    r.title,
                    None,
                    r.level,
                    r.techniques,
                    r.tactics,
                    compiled[vendor],
                    support[vendor].get("needs"),
                    None,
                )
            )
    return out


def _search_body(
    q: str, tf: str, start: datetime, end: datetime, default_field: str | None = None
) -> dict[str, Any]:
    qs: dict[str, Any] = {
        "query": q,
        "allow_leading_wildcard": True,  # generated from validated Sigma
        "default_operator": "AND",
    }
    if default_field:  # keyword rules: search the raw log line only, never every field
        qs["default_field"] = default_field
    return {
        "size": MAX_ALERTS_PER_RULE + 1,
        "timeout": "20s",
        "track_total_hits": False,
        "sort": [{tf: {"order": "asc"}}],
        "query": {
            "bool": {
                "must": [{"query_string": qs}],
                "filter": [
                    {
                        "range": {
                            tf: {
                                "gt": int(start.timestamp() * 1000),
                                "lte": int(end.timestamp() * 1000),
                                "format": "epoch_millis",
                            }
                        }
                    }
                ],
            }
        },
    }


async def _msearch(adapter: Any, index: str, bodies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    head = json.dumps({"index": index, "ignore_unavailable": True, "allow_no_indices": True})
    payload = "".join(f"{head}\n{json.dumps(b)}\n" for b in bodies)
    r = await adapter.request(
        "POST",
        "/_msearch",
        content=payload,
        headers={"Content-Type": "application/x-ndjson"},
        params={"max_concurrent_searches": 1},  # never fan out heavy searches in parallel
    )
    if r.status_code >= 400:
        raise ConnectorError(f"msearch failed: {adapter.error(r)}")
    return r.json().get("responses") or []  # type: ignore[no-any-return]


async def _handle_hits(
    db: AsyncSession,
    c: Connector,
    adapter: Any,
    cfg: Any,
    rule: Runnable,
    hits: list[dict[str, Any]],
    budget: dict[str, int],
    vendor: str = "wazuh",
    index: str | None = None,
) -> tuple[int, list[uuid.UUID], datetime | None]:
    from vexora.ai_intelligence.orchestration import engine
    from vexora.integrations.connectors.service import SEVERITY_RANK, _trigger
    from vexora.threat_intelligence.detection import executors

    new_alerts: list[uuid.UUID] = []
    last_time: datetime | None = None
    n = 0
    threshold = SEVERITY_RANK.get(cfg.orchestrate_min_severity, 99)
    for h in hits:
        if vendor == "wazuh":
            ref = f"{h['_index']}/{h['_id']}"[:512]
        else:
            ref = executors.row_ref(vendor, h, index)
        exists = await db.scalar(
            select(DetectionHit.id).where(
                DetectionHit.rule_kind == rule.kind,
                DetectionHit.rule_id == rule.id,
                DetectionHit.connector_id == c.id,
                DetectionHit.source_ref == ref,
            )
        )
        if exists:
            continue
        if vendor == "wazuh":
            a = adapter.normalize(
                RawEvent(
                    source_event_id=f"sigma:{rule.uid}:{ref}"[:256],
                    source_ref=ref,
                    document=h.get("_source") or {},
                    sort=[],
                )
            )
        else:
            a = executors.canonical(vendor, c.product, h, ref)
            a.source_event_id = f"sigma:{rule.uid}:{ref}"[:256]
        last_time = a.event_time
        # Only Wazuh indexes the matched event itself as an alert VEXORA may already hold.
        existing = (
            await db.scalar(
                select(Alert.id).where(Alert.connector_id == c.id, Alert.source_event_id == ref)
            )
            if vendor == "wazuh"
            else None
        )
        alert_id, created = existing, False
        if existing is None:
            severity = LEVEL_TO_SEVERITY.get(rule.level or "", a.severity)
            values = {k: v for k, v in a.__dict__.items() if k != "extra"}
            values.update(
                title=f"Sigma: {rule.title}"[:500],
                severity=severity,
                source_severity=f"sigma {rule.level or 'unspecified'}",
                source_level=None,
                rule_id=f"sigma:{rule.uid}"[:64],
                rule_groups=["sigma", rule.kind],
                category="detection_rule",
                mitre_techniques=sorted(set(rule.techniques) | set(a.mitre_techniques)),
                mitre_tactics=sorted(set(rule.tactics) | set(a.mitre_tactics)),
                raw={
                    **a.raw,
                    "_vexora_sigma": {
                        "title": rule.title,
                        "author": rule.author,
                        "id": rule.uid,
                        "url": rule.url,
                        "kind": rule.kind,
                        "license": rule.license,
                    },
                },
            )
            res = await db.execute(
                insert(Alert)
                .values(id=uuid.uuid4(), connector_id=c.id, status="new", **values)
                .on_conflict_do_nothing(constraint="uq_alerts_source_event")
                .returning(Alert.id)
            )
            alert_id = res.scalar_one_or_none()
            created = alert_id is not None
            if created:
                new_alerts.append(alert_id)  # type: ignore[arg-type]
                a.severity, a.title, a.category = severity, values["title"], "detection_rule"
                a.mitre_techniques = values["mitre_techniques"]
                if SEVERITY_RANK[severity] >= threshold and budget["runs"] > 0:
                    alert = await db.get(Alert, alert_id)
                    run, _ = await engine.create_run(
                        db,
                        _trigger(a),
                        trigger_type="event",
                        actor=DETECTION_ACTOR,
                        idempotency_key=f"alert:{alert_id}",
                    )
                    alert.orchestration_run_id = run.id  # type: ignore[union-attr]
                    budget["runs"] -= 1
        await db.execute(
            insert(DetectionHit)
            .values(
                id=uuid.uuid4(),
                rule_kind=rule.kind,
                rule_id=rule.id,
                rule_title=rule.title[:300],
                rule_author=(rule.author or "")[:500] or None,
                rule_level=rule.level,
                connector_id=c.id,
                source_ref=ref,
                alert_id=alert_id,
                event_time=a.event_time,
                created_alert=created,
            )
            .on_conflict_do_nothing(constraint="uq_detection_hits_event")
        )
        n += 1
    return n, new_alerts, last_time


async def _auto_disable(db: AsyncSession, rule: Runnable, st: DetectionRun) -> None:
    from vexora.core.audit import service as audit

    model = SigmaLibraryRule if rule.kind == "library" else DetectionRule
    row = await db.get(model, rule.id)
    if row is not None and row.enabled:
        row.enabled = False
    st.last_status = "disabled"
    st.last_error = (
        f"disabled automatically after {MAX_CONSECUTIVE_ERRORS} consecutive failed runs; "
        f"last error: {st.last_error}"
    )[:500]
    audit.record(
        db,
        category="detection",
        action="detection_rule.auto_disable",
        actor=DETECTION_ACTOR,
        resource_type="sigma_library_rule" if rule.kind == "library" else "detection_rule",
        resource_id=rule.id,
        details={"title": rule.title, "error": st.last_error},
    )


async def _auto_disable_analytic(db: AsyncSession, rule: Any, st: DetectionRun) -> None:
    from vexora.core.audit import service as audit

    rule.enabled = False
    st.last_status = "disabled"
    st.last_error = (
        f"disabled automatically after {MAX_CONSECUTIVE_ERRORS} consecutive failed runs; "
        f"last error: {st.last_error}"
    )[:500]
    audit.record(
        db,
        category="detection",
        action="analytic.auto_disable",
        actor=DETECTION_ACTOR,
        resource_type="analytic_rule",
        resource_id=rule.id,
        details={"title": rule.title, "error": st.last_error},
    )


async def run_connector(db: AsyncSession, c: Connector, adapter: Any = None) -> dict[str, Any]:
    from vexora.soc_operations.correlation import service as correlation

    vendor = vendor_of(c)
    if vendor is None:
        return {"skipped": "unsupported connector"}
    cfg = integrations.spec_of(c).config_model.model_validate(c.config)
    own = adapter is None
    adapter = adapter or integrations.build_adapter(c)
    summary = {"rules": 0, "hits": 0, "alerts": 0, "errors": 0, "no_data": 0, "noisy": 0}
    try:
        info = (c.cursor or {}).get("detection_data") or {}
        checked = info.get("checked_at")
        if not checked or utcnow() - datetime.fromisoformat(checked) > AVAILABILITY_TTL:
            info = await refresh_availability(db, c, adapter)
        needs = info.get("needs") or {}
        rules = await enabled_rules(db, vendor)
        states = {
            (s.rule_kind, s.rule_id): s
            for s in (
                await db.scalars(select(DetectionRun).where(DetectionRun.connector_id == c.id))
            ).all()
        }
        never = datetime.min.replace(tzinfo=utcnow().tzinfo)

        def last_run(r: Runnable) -> datetime:
            st = states.get((r.kind, r.id))
            return st.last_run_at if st and st.last_run_at else never

        rules.sort(key=last_run)  # least recently run first
        lucene = vendor in LUCENE
        rules = rules[: MAX_RULES_PER_CYCLE if lucene else MAX_RULES_SEQUENTIAL]
        end = utcnow() - INGEST_LAG
        budget = {"runs": MAX_RUNS_PER_CYCLE}
        index = event_index(c, cfg, info)

        def state_of(r: Runnable) -> DetectionRun:
            st = states.get((r.kind, r.id))
            if st is None:
                st = DetectionRun(
                    rule_kind=r.kind, rule_id=r.id, connector_id=c.id, hits_total=0, last_hits=0
                )
                db.add(st)
                states[(r.kind, r.id)] = st
            return st

        def window(r: Runnable) -> datetime | None:
            """Start of the window, or None when the rule's data does not exist (no query)."""
            st = state_of(r)
            if r.need and not needs.get(r.need):
                st.last_run_at, st.last_status, st.last_error = utcnow(), "no_data", None
                st.last_until = end
                summary["no_data"] += 1
                return None
            begin = (st.last_until - OVERLAP) if st.last_until else end - FIRST_LOOKBACK
            return max(begin, end - MAX_WINDOW)

        async def failed(r: Runnable, message: str) -> None:
            st = state_of(r)
            st.last_run_at, st.last_status, st.last_error = utcnow(), "error", message[:500]
            st.consecutive_errors = (st.consecutive_errors or 0) + 1
            summary["rules"] += 1
            summary["errors"] += 1
            if st.consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
                await _auto_disable(db, r, st)
                summary["auto_disabled"] = summary.get("auto_disabled", 0) + 1

        async def matched(r: Runnable, hits: list[dict[str, Any]]) -> list[uuid.UUID]:
            st = state_of(r)
            summary["rules"] += 1
            st.last_run_at, st.consecutive_errors = utcnow(), 0
            noisy = len(hits) > MAX_ALERTS_PER_RULE
            n, new_ids, _ = await _handle_hits(
                db, c, adapter, cfg, r, hits[:MAX_ALERTS_PER_RULE], budget, vendor, index
            )
            st.last_hits = n
            st.hits_total = (st.hits_total or 0) + n
            if n:
                st.last_hit_at = utcnow()
            st.last_status = "noisy" if noisy else "ok"
            st.last_error = (
                f"more than {MAX_ALERTS_PER_RULE} matches in one run; only the first "
                f"{MAX_ALERTS_PER_RULE} were processed. Tune or disable this rule."
                if noisy
                else None
            )
            summary["noisy"] += int(noisy)
            st.last_until = end
            summary["hits"] += n
            summary["alerts"] += len(new_ids)
            return new_ids

        def abort(todo: list[Runnable], exc: Exception) -> None:
            for r in todo:
                st = state_of(r)
                st.last_run_at, st.last_status, st.last_error = utcnow(), "error", str(exc)[:500]
            summary["errors"] += len(todo)
            summary["aborted"] = str(exc)[:300]

        if lucene:
            for i in range(0, len(rules), BATCH):
                todo, bodies = [], []
                for r in rules[i : i + BATCH]:
                    begin = window(r)
                    if begin is None:
                        continue
                    todo.append(r)
                    raw_field = sigma.RAW_LOG_FIELD[vendor] if r.need == "any" else None
                    bodies.append(_search_body(r.query, cfg.time_field, begin, end, raw_field))
                if not todo:
                    await db.commit()
                    continue
                try:
                    responses = await _msearch(adapter, index, bodies)
                except (ConnectorError, tls.TLSPinMismatch) as exc:
                    abort(todo, exc)
                    await db.commit()
                    break  # SIEM unreachable or rejected the request: send nothing more
                new_ids: list[uuid.UUID] = []
                for r, resp in zip(todo, responses, strict=False):
                    if resp.get("error") or resp.get("timed_out"):
                        err = resp.get("error") or {"reason": "search timed out (20 s)"}
                        reason = err.get("reason") if isinstance(err, dict) else str(err)
                        root = (
                            (err.get("root_cause") or [{}])[0].get("reason")
                            if isinstance(err, dict)
                            else None
                        )
                        await failed(r, str(root or reason))
                        continue
                    new_ids += await matched(r, (resp.get("hits") or {}).get("hits") or [])
                await correlation.link_alerts(db, new_ids)
                await db.commit()
        else:
            from vexora.threat_intelligence.detection import executors

            for r in rules:
                begin = window(r)
                if begin is None:
                    await db.commit()
                    continue
                try:
                    if vendor == "splunk":
                        rows = await executors.splunk_run(adapter, cfg, r.query, begin, end)
                    elif vendor == "sentinel":
                        rows = await executors.sentinel_run(adapter, r.query, begin, end)
                    else:
                        rows = await executors.qradar_run(adapter, r.query, begin, end)
                except executors.RuleQueryError as exc:
                    await failed(r, str(exc))
                    await db.commit()
                    continue
                except (ConnectorError, tls.TLSPinMismatch) as exc:
                    abort([r], exc)
                    await db.commit()
                    break
                new_ids = await matched(r, rows)
                await correlation.link_alerts(db, new_ids)
                await db.commit()
        if "aborted" not in summary:
            from vexora.threat_intelligence.detection import analytics

            new_ids = await analytics.run_connector(
                db, c, adapter, cfg, vendor, index, needs, end, budget, summary
            )
            await correlation.link_alerts(db, new_ids)
            await db.commit()
    finally:
        if own:
            await adapter.aclose()
    return summary


async def run_cycle() -> dict[str, Any]:
    """One detection cycle over every validated Lucene SIEM connector (single worker).

    The advisory lock is held by a dedicated connection for the whole cycle: session
    connections change across commits, and a session-level lock must be released on
    the connection that took it.
    """
    out: dict[str, Any] = {}
    async with get_engine().connect() as lock_conn:
        locked = await lock_conn.scalar(text("select pg_try_advisory_lock(:k)"), {"k": LOCK_KEY})
        await lock_conn.commit()
        if not locked:
            return {"skipped": "another worker holds the detection lock"}
        try:
            async with get_sessionmaker()() as db:
                conns = (
                    await db.scalars(
                        select(Connector).where(
                            Connector.kind == "siem", Connector.enabled.is_(True)
                        )
                    )
                ).all()
                for c in conns:
                    if vendor_of(c) is None or not (c.last_test_result or {}).get("ok"):
                        continue
                    try:
                        out[c.name] = await run_connector(db, c)
                    except Exception as exc:  # never crash the worker
                        log.exception("detection cycle failed", extra={"connector": str(c.id)})
                        await db.rollback()
                        out[c.name] = {"error": type(exc).__name__}
                try:  # noise analytics: recommendations from VEXORA's own alerts
                    from vexora.threat_intelligence.detection import tuning

                    out["_noise_tuning"] = await tuning.scan(db)
                except Exception:
                    log.exception("noise tuning scan failed")
                    await db.rollback()
        finally:
            await lock_conn.execute(text("select pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
            await lock_conn.commit()
    log.info("detection cycle", extra={"result": out})
    return out
