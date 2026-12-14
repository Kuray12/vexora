"""The allowlist of tools skills may call. All read-only; outputs are bounded.

Each tool declares the permission it needs. A skill must declare that permission,
and whoever runs the skill must hold it, so a skill never widens anyone's access.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow

HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)
DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9.:_\-@/]{1,256}$")


class ToolError(Exception):
    """The tool could not run (bad argument, missing source); the message is safe to show."""


@dataclass
class Context:
    db: AsyncSession
    permissions: frozenset[str]
    actor: Any
    user_id: Any
    ai_available: bool
    ai_invocations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    permission: str
    args: dict[str, str]  # name -> description
    run: Callable[..., Awaitable[dict[str, Any]]]
    ai: bool = False
    siem: bool = False
    egress: str | None = None
    code: bool = False  # runs skill-supplied code in the sandbox runner


def indicator_kind(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if "@" in v and DOMAIN_RE.match(v.split("@", 1)[1]):
        return "email"
    if HASH_RE.match(v):
        return "file_hash"
    if DOMAIN_RE.match(v):
        return "domain"
    return "string"


def _entity_type(kind: str) -> str:
    return {"email": "user", "string": "user"}.get(kind, kind)


async def _ti_lookup(ctx: Context, value: str) -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.service import matches_for, virustotal_for

    kind = indicator_kind(value)
    entities = [{"type": _entity_type(kind), "value": value}]
    if kind == "domain":
        entities.append({"type": "host", "value": value})
    matches = await matches_for(ctx.db, entities)
    vt = await virustotal_for(ctx.db, entities)
    return {
        "value": value,
        "kind": kind,
        "matched": bool(matches),
        # Stored VirusTotal lookups (engine counts from the last analysis), if any.
        "virustotal": [
            {
                k: r[k]
                for k in ("found", "malicious", "suspicious", "harmless", "undetected", "label")
            }
            | {"checked_at": r["checked_at"]}
            for r in vt[:3]
        ],
        "matches": [
            {
                "source": m["source"]["name"],
                "type": m["indicator"]["type"],
                "threat": m["indicator"]["threat"],
                "confidence": m["indicator"]["confidence"],
                "tags": m["indicator"]["tags"][:8],
                "last_seen": m["indicator"]["last_seen"],
                "attributed_to": [a["name"] for a in m.get("attributed_to") or []],
            }
            for m in matches[:20]
        ],
        "note": "no match is not proof the value is clean" if not matches else None,
    }


async def _ip_reputation(ctx: Context, ip: str) -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.service import reputation_for

    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ToolError(f"'{ip}' is not an IP address") from exc
    rows = await reputation_for(ctx.db, [ip])
    return {"ip": ip, "checked": bool(rows), "reputation": rows[:5]}


async def _alerts_search(
    ctx: Context, value: str, hours: Any = 168, limit: Any = 25
) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.correlation.models import AlertEntity, Entity

    hours, limit = _int(hours, 1, 720, "hours"), _int(limit, 1, 50, "limit")
    since = utcnow() - timedelta(hours=hours)
    key = value.strip().lower()[:512]
    base = (
        select(Alert)
        .join(AlertEntity, AlertEntity.alert_id == Alert.id)
        .join(Entity, Entity.id == AlertEntity.entity_id)
        .where(Entity.key == key, Alert.event_time >= since)
    )
    ids = base.with_only_columns(Alert.id).distinct().subquery()
    total = await ctx.db.scalar(select(func.count()).select_from(ids))
    rows = (
        await ctx.db.scalars(base.distinct().order_by(Alert.event_time.desc()).limit(limit))
    ).all()
    by_sev: dict[str, int] = {}
    for a in rows:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    return {
        "value": value,
        "hours": hours,
        "total": int(total or 0),
        "by_severity_shown": by_sev,
        "alerts": [
            {
                "id": str(a.id),
                "time": a.event_time.isoformat(),
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "rule_id": a.rule_id,
                "mitre": a.mitre_techniques[:5],
            }
            for a in rows
        ],
    }


async def _entity_profile(ctx: Context, value: str) -> dict[str, Any]:
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.correlation.models import AlertEntity, Entity

    key = value.strip().lower()[:512]
    ents = (await ctx.db.scalars(select(Entity).where(Entity.key == key))).all()
    if not ents:
        return {"value": value, "known": False}
    out = []
    for e in ents[:5]:
        rules = (
            await ctx.db.execute(
                select(Alert.title, func.count())
                .join(AlertEntity, AlertEntity.alert_id == Alert.id)
                .where(AlertEntity.entity_id == e.id)
                .group_by(Alert.title)
                .order_by(func.count().desc())
                .limit(5)
            )
        ).all()
        out.append(
            {
                "type": e.type,
                "value": e.value,
                "alert_count": e.alert_count,
                "first_seen": e.first_seen.isoformat(),
                "last_seen": e.last_seen.isoformat(),
                "top_alerts": [{"title": t, "count": int(n)} for t, n in rules],
            }
        )
    return {"value": value, "known": True, "entities": out}


async def _vulns_asset(ctx: Context, host: str) -> dict[str, Any]:
    from vexora.threat_intelligence.threat_intel.models import CveIntel
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding as F
    from vexora.threat_intelligence.vulnerabilities.service import priority

    rows = (
        await ctx.db.execute(
            select(F.cve, F.severity, F.package_name, F.cvss_score, CveIntel.kev, CveIntel.epss)
            .outerjoin(CveIntel, CveIntel.cve == F.cve)
            .where(func.lower(F.asset) == host.strip().lower(), F.status == "active")
        )
    ).all()
    counts: dict[str, int] = {}
    ranked = []
    for cve, sev, pkg, cvss, kev, epss in rows:
        p = priority(kev=bool(kev), epss=epss, cvss=cvss)
        counts[p] = counts.get(p, 0) + 1
        ranked.append(
            {
                "cve": cve,
                "priority": p,
                "severity": sev,
                "package": pkg,
                "kev": bool(kev),
                "epss": epss,
            }
        )
    order = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
    ranked.sort(key=lambda r: (order[r["priority"]], -(r["epss"] or 0)))
    return {"host": host, "active_findings": len(rows), "by_priority": counts, "top": ranked[:10]}


async def _siem_find(ctx: Context, value: str, hours: Any = 24) -> dict[str, Any]:
    """Exact-value search in every validated SIEM connector, bounded and read-only."""
    from vexora.integrations.connectors import service as integrations
    from vexora.integrations.connectors import tls
    from vexora.integrations.connectors.base import ConnectorError
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.detection import executors, runner

    if not SAFE_VALUE_RE.match(value or ""):
        raise ToolError("the value may only contain letters, digits and . : _ - @ /")
    hours = _int(hours, 1, 24, "hours")
    end = utcnow()
    start = end - timedelta(hours=hours)
    out = []
    conns = (
        await ctx.db.scalars(
            select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
        )
    ).all()
    for c in conns:
        vendor = runner.vendor_of(c)
        if vendor is None or not (c.last_test_result or {}).get("ok"):
            continue
        cfg = integrations.spec_of(c).config_model.model_validate(c.config)
        adapter = integrations.build_adapter(c)
        res: dict[str, Any] = {"connector": c.name, "vendor": vendor}
        try:
            if vendor in runner.LUCENE:
                info = (c.cursor or {}).get("detection_data") or {}
                body = runner._search_body(f'"{value}"', cfg.time_field, start, end)
                body["size"] = 20
                body["query"]["bool"]["must"][0]["query_string"]["allow_leading_wildcard"] = False
                r = (await runner._msearch(adapter, runner.event_index(c, cfg, info), [body]))[0]
                if r.get("error"):
                    raise executors.RuleQueryError(str(r["error"])[:300])
                hits = (r.get("hits") or {}).get("hits") or []
                res["events"] = len(hits)
                res["sample"] = [
                    {
                        "time": (h.get("_source") or {}).get(cfg.time_field),
                        "ref": f"{h['_index']}/{h['_id']}",
                    }
                    for h in hits[:5]
                ]
            elif vendor == "splunk":
                rows = await executors.splunk_run(adapter, cfg, f'"{value}"', start, end)
                res["events"], res["sample"] = (
                    len(rows),
                    [{"time": r.get("_time"), "host": r.get("host")} for r in rows[:5]],
                )
            elif vendor == "sentinel":
                rows = await executors.sentinel_run(adapter, f'search "{value}"', start, end)
                res["events"], res["sample"] = (
                    len(rows),
                    [{"time": r.get("TimeGenerated"), "table": r.get("$table")} for r in rows[:5]],
                )
            else:  # QRadar: payload scans are costly, cap the window at 6 hours
                q_start = max(start, end - timedelta(hours=6))
                rows = await executors.qradar_run(
                    adapter, f"UTF8(payload) ILIKE '%{value}%'", q_start, end
                )
                res["events"], res["sample"] = (
                    len(rows),
                    [{"time": r.get("starttime"), "source": r.get("logsource")} for r in rows[:5]],
                )
                res["window_hours"] = 6
            res["limited"] = res["events"] >= 20
        except (ConnectorError, tls.TLSPinMismatch, executors.RuleQueryError) as exc:
            res["error"] = str(exc)[:300]
        finally:
            await adapter.aclose()
        out.append(res)
    return {"value": value, "hours": hours, "results": out, "searched": len(out)}


async def _siem_query(ctx: Context, connector: str, query: str, hours: Any = 24) -> dict[str, Any]:
    """Native read-only query (Lucene, KQL, SPL allowlist, AQL SELECT) on one SIEM connector."""
    from vexora.core.audit import service as audit
    from vexora.integrations.connectors import service as integrations
    from vexora.integrations.connectors import tls
    from vexora.integrations.connectors.base import ConnectorError
    from vexora.integrations.connectors.models import Connector
    from vexora.threat_intelligence.hunting import service as hunting

    hours = _int(hours, 1, 24, "hours")
    if not query or len(query) > 2000:
        raise ToolError("query must be 1-2000 characters")
    conns = (
        await ctx.db.scalars(
            select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
        )
    ).all()
    usable = [c for c in conns if hunting.language_of(c) and (c.last_test_result or {}).get("ok")]
    c = next((x for x in usable if x.name.lower() == (connector or "").strip().lower()), None)
    if c is None:
        raise ToolError(
            "unknown SIEM connector; available: "
            + (", ".join(f"{x.name} ({hunting.language_of(x)})" for x in usable) or "none")
        )
    lang = hunting.language_of(c)
    end = utcnow()
    start = end - timedelta(hours=hours)
    cfg = integrations.spec_of(c).config_model.model_validate(c.config)
    adapter = integrations.build_adapter(c)
    error = None
    rows: list[dict[str, Any]] = []
    truncated = False
    try:
        rows, truncated, _ = await hunting.run(
            adapter, c, cfg, query=query, start=start, end=end, limit=20, index=None
        )
    except (ConnectorError, tls.TLSPinMismatch) as exc:
        error = str(exc)[:500]
    finally:
        await adapter.aclose()
    audit.record(
        ctx.db,
        category="hunting",
        action="hunt.run",
        actor=ctx.actor,
        outcome="failure" if error else "success",
        resource_type="connector",
        resource_id=c.id,
        details={
            "via": "ai_agent",
            "connector": c.name,
            "language": lang,
            "query": query[:2000],
            "hours": hours,
            "results": len(rows),
            "error": error,
        },
    )
    if error:
        raise ToolError(f"{c.name}: {error}")
    return {
        "connector": c.name,
        "language": lang,
        "hours": hours,
        "events": len(rows),
        "truncated": truncated,
        "rows": [
            {
                "time": r.get("time"),
                "host": r.get("host"),
                "title": r.get("title"),
                "doc": hunting._trim(r.get("doc") or {}),
            }
            for r in rows
        ],
    }


async def _ai_summarize(ctx: Context, instructions: str, evidence: Any = None) -> dict[str, Any]:
    from pydantic import BaseModel, ConfigDict

    from vexora.ai_intelligence.llm import gateway

    class Out(BaseModel):
        model_config = ConfigDict(extra="forbid")
        summary: str
        key_findings: list[str]
        recommended_actions: list[str]
        confidence: str
        limitations: list[str]

    if not ctx.ai_available:
        raise ToolError("no active AI provider")
    ev = evidence if isinstance(evidence, dict) else {"evidence": evidence}
    sensitive = [(t, v) for t, v in _sensitive_values(ev)]
    try:
        res = await gateway.generate(
            task="skill_summary",
            output_model=Out,
            system=(
                "You are a SOC analyst. Summarise only what the evidence shows; say what is "
                "unknown. Never invent indicators, hosts, users or results."
            ),
            instructions=str(instructions)[:21_000]
            + " Confidence must be one of: low, medium, high.",
            evidence=ev,
            sensitive=sensitive,
        )
    except (gateway.LLMUnavailable, gateway.LLMBudgetExceeded, gateway.LLMCallFailed) as exc:
        raise ToolError(str(exc)[:300]) from exc
    ctx.ai_invocations.append(str(res.invocation_id))
    return {
        **res.output,
        "model": res.model,
        "provider": res.provider_name,
        "pseudonymized": res.pseudonymized,
    }


def _sensitive_values(obj: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("value", "ip", "host") and isinstance(v, str):
                    kind = indicator_kind(v)
                    out.append(("ip" if kind == "ip" else "host" if k == "host" else "value", v))
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(obj)
    return out[:50]


def _int(v: Any, lo: int, hi: int, name: str) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"{name} must be a number") from exc
    if not lo <= n <= hi:
        raise ToolError(f"{name} must be between {lo} and {hi}")
    return n


async def _sandbox_python(
    ctx: Context,
    code: str,
    input: Any = None,
    timeout: Any = 10,  # noqa: ASYNC109 - argument names are the manifest's
) -> dict[str, Any]:
    """Hand the step's code to the sandbox runner; never executed in this process."""
    from vexora.ai_intelligence.skills import sandbox

    timeout = _int(timeout, 1, sandbox.MAX_TIMEOUT, "timeout")
    try:
        return await sandbox.run_code(code, input, timeout)
    except (sandbox.SandboxUnavailable, sandbox.SandboxFailed) as exc:
        raise ToolError(str(exc)[:500]) from exc
    except ValueError as exc:
        raise ToolError(str(exc)[:300]) from exc


TOOLS: dict[str, Tool] = {
    t.name: t
    for t in [
        Tool(
            "ti.lookup",
            "Threat intelligence lookup",
            "Indicators from your TI sources that equal the value (exact match), with attribution.",
            "threat_intel.read",
            {"value": "IP, domain, URL, hash or e-mail"},
            _ti_lookup,
        ),
        Tool(
            "ti.ip_reputation",
            "IP reputation",
            "Latest reputation checks of an IP (e.g. AbuseIPDB).",
            "threat_intel.read",
            {"ip": "IP address"},
            _ip_reputation,
        ),
        Tool(
            "alerts.search",
            "Alerts involving a value",
            "Alerts whose entities include the value (host, user, IP, ...).",
            "alerts.read",
            {"value": "entity value", "hours": "1-720", "limit": "1-50"},
            _alerts_search,
        ),
        Tool(
            "entity.profile",
            "Entity profile",
            "What VEXORA knows about the entity across all alerts.",
            "attack_graph.read",
            {"value": "entity value"},
            _entity_profile,
        ),
        Tool(
            "vulns.asset",
            "Asset vulnerabilities",
            "Active vulnerability findings on a host, prioritised.",
            "vulnerabilities.read",
            {"host": "asset name"},
            _vulns_asset,
        ),
        Tool(
            "siem.find_value",
            "Search the SIEMs for a value",
            "Exact-value search over the last hours in every validated SIEM "
            "(read-only, max 20 events).",
            "threat_hunting.execute",
            {"value": "value to search", "hours": "1-24"},
            _siem_find,
            siem=True,
        ),
        Tool(
            "siem.query",
            "Query a SIEM in its own language",
            "Read-only native query on one SIEM connector, max 20 rows: Lucene (Wazuh/Elastic), "
            "KQL (Sentinel), SPL search + reporting commands (Splunk), one AQL SELECT (QRadar). "
            "VEXORA sets the index and time window. Audited.",
            "threat_hunting.execute",
            {
                "connector": "SIEM connector name",
                "query": "query in that SIEM's language",
                "hours": "1-24",
            },
            _siem_query,
            siem=True,
        ),
        Tool(
            "ai.summarize",
            "AI summary",
            "Summary, findings and recommended actions from earlier steps' outputs "
            "(one billed AI call).",
            "ai.execute",
            {"instructions": "what to summarise", "evidence": "step outputs"},
            _ai_summarize,
            ai=True,
            egress="AI provider",
        ),
        Tool(
            "sandbox.python",
            "Python in the sandbox runner",
            "Runs the step's Python code (standard-library computation modules only) in the "
            "isolated sandbox runner: no network, read-only file system, CPU/memory/time "
            "limits. The code gets INPUT and sets RESULT (JSON). Only in signed or custom "
            "skills; needs the optional sandbox runner.",
            "skills.execute",
            {
                "code": "Python source (literal, max 20,000 characters)",
                "input": "JSON passed to the code as INPUT (may reference earlier steps)",
                "timeout": "1-30 seconds",
            },
            _sandbox_python,
            code=True,
        ),
    ]
}
