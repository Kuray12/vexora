"""Asset inventory: discovery, matching and the criticality factor used in scoring.

Discovery
---------
* **Alerts** (every run): host names seen as an alert's asset or host entity, and the IPs the
  SIEM reported next to them. This is what the SOC actually sees; no extra access needed.
* **Velociraptor** (every 6 hours, per enabled connector): enrolled clients with host name,
  OS and last-seen time (read-only VQL ``clients()``).

Discovery only fills technical fields (IPs, OS, sources, first/last seen). Criticality,
environment, owner, business unit, location, tags and notes are set by people (form or CSV
import) and are never overwritten by discovery.

Matching
--------
An alert's asset matches an inventory asset by host name (full or first label, case-
insensitive) or, when the alert names an IP, by an IP listed on the asset.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import logging
import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.soc_operations.assets.models import CRITICALITIES, ENVIRONMENTS, Asset

log = logging.getLogger("vexora.assets")

# Points added to an alert's pre-score / a case's risk score for the asset's criticality.
CRITICALITY_POINTS = {"critical": 20, "high": 10, "medium": 0, "low": -5}
HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$")
MAX_IPS = 16
VELO_EVERY = timedelta(hours=6)
_PROGRESS_KEY = "assets.discovery"


def is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def norm_host(v: str | None) -> str | None:
    """Lower-case host name, or None when it is empty, an IP or not a host name."""
    if not v:
        return None
    h = str(v).strip().lower().rstrip(".")
    if "\\" in h:  # DOMAIN\HOST
        h = h.rsplit("\\", 1)[-1]
    if not h or is_ip(h) or not HOST_RE.match(h) or h in {"localhost", "unknown", "-", "n/a"}:
        return None
    return h


def short(h: str) -> str:
    return h.split(".", 1)[0]


# --------------------------------------------------------------------------- matching


async def match(db: AsyncSession, names: list[str]) -> dict[str, Asset]:
    """Map each given asset name or IP to its inventory asset (missing ones are left out)."""
    hosts = {n: norm_host(n) for n in names if n}
    ips = [n.strip() for n in names if n and is_ip(n.strip())]
    conds = []
    hs = {h for h in hosts.values() if h}
    if hs:
        conds += [Asset.hostname.in_(hs), Asset.short_name.in_({short(h) for h in hs})]
    for ip in ips[:200]:
        conds.append(Asset.ips.contains([ip]))
    if not conds:
        return {}
    rows = (await db.scalars(select(Asset).where(or_(*conds)))).all()
    by_host = {a.hostname: a for a in rows}
    by_short: dict[str, list[Asset]] = {}
    for a in rows:
        by_short.setdefault(a.short_name, []).append(a)
    out: dict[str, Asset] = {}
    for name, h in hosts.items():
        if h and h in by_host:
            out[name] = by_host[h]
        elif h and len(by_short.get(short(h), [])) == 1:  # unambiguous short-name match
            out[name] = by_short[short(h)][0]
    for ip in ips:
        hit = [a for a in rows if ip in (a.ips or [])]
        if len(hit) == 1:
            out[ip] = hit[0]
    return out


def criticality_reason(a: Asset | None) -> tuple[int, str | None]:
    if a is None or not a.criticality:
        return 0, None
    pts = CRITICALITY_POINTS[a.criticality]
    if not pts:
        return 0, None
    return pts, f"{a.criticality} asset ({a.hostname})"


# --------------------------------------------------------------------------- upsert


async def observe(
    db: AsyncSession,
    hostname: str,
    *,
    source: str,
    seen_at: datetime,
    ips: list[str] | None = None,
    os: str | None = None,
) -> None:
    """Record that ``hostname`` was seen by ``source`` (insert or refresh technical fields)."""
    h = norm_host(hostname)
    if h is None:
        return
    ips = [i for i in dict.fromkeys(ips or []) if is_ip(i)][:MAX_IPS]
    now = utcnow()
    stmt = insert(Asset).values(
        hostname=h,
        short_name=short(h),
        ips=ips,
        os=os,
        tags=[],
        sources={source: seen_at.isoformat()},
        first_seen_at=seen_at,
        last_seen_at=seen_at,
        created_at=now,
        updated_at=now,
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[Asset.hostname],
        set_={
            "os": func.coalesce(stmt.excluded.os, Asset.os),
            "sources": Asset.sources.op("||")(stmt.excluded.sources),
            "first_seen_at": func.least(Asset.first_seen_at, stmt.excluded.first_seen_at),
            "last_seen_at": func.greatest(Asset.last_seen_at, stmt.excluded.last_seen_at),
        },
    )
    await db.execute(stmt)
    if ips:
        a = await db.scalar(select(Asset).where(Asset.hostname == h))
        if a is not None:
            merged = list(dict.fromkeys([*ips, *(a.ips or [])]))[:MAX_IPS]
            if merged != list(a.ips or []):
                a.ips = merged


async def discover_from_alerts(db: AsyncSession, since: datetime) -> int:
    """Assets from alerts received since ``since``: the alert asset plus its IP entities."""
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.correlation.models import AlertEntity, Entity

    rows = (
        await db.execute(
            select(Alert.id, Alert.asset, Alert.event_time)
            .where(Alert.ingested_at >= since, Alert.asset.is_not(None))
            .order_by(Alert.ingested_at)
            .limit(5000)
        )
    ).all()
    seen: dict[str, dict[str, Any]] = {}
    ids_by_host: dict[str, list[Any]] = {}
    for aid, asset, when in rows:
        h = norm_host(asset)
        if h is None:
            continue
        cur = seen.setdefault(h, {"at": when, "ips": []})
        cur["at"] = max(cur["at"], when)
        ids_by_host.setdefault(h, []).append(aid)
    if not seen:
        return 0
    # IPs reported on the same alerts (agent IP etc.); only private ranges are taken as the
    # host's own address so attacker sources do not end up on the asset.
    all_ids = [i for ids in ids_by_host.values() for i in ids][:5000]
    ip_rows = (
        await db.execute(
            select(AlertEntity.alert_id, Entity.value)
            .join(Entity, Entity.id == AlertEntity.entity_id)
            .where(AlertEntity.alert_id.in_(all_ids), Entity.type == "ip")
        )
    ).all()
    ip_by_alert: dict[Any, list[str]] = {}
    for aid, v in ip_rows:
        try:
            if ipaddress.ip_address(v).is_private:
                ip_by_alert.setdefault(aid, []).append(v)
        except ValueError:
            continue
    for h, ids in ids_by_host.items():
        ips: list[str] = []
        per_alert = [ip_by_alert.get(i, []) for i in ids]
        # an IP counts as the host's only when every alert carrying IPs names just that one
        singles = {tuple(x) for x in per_alert if x}
        if len(singles) == 1 and len(next(iter(singles))) == 1:
            ips = list(next(iter(singles)))
        await observe(db, h, source="alerts", seen_at=seen[h]["at"], ips=ips)
    return len(seen)


async def discover_from_velociraptor(db: AsyncSession) -> dict[str, int]:
    """Enrolled clients of every enabled, healthy Velociraptor connector."""
    from vexora.integrations.connectors import service as isvc
    from vexora.integrations.connectors.models import Connector

    out: dict[str, int] = {}
    conns = (
        await db.scalars(
            select(Connector).where(Connector.vendor == "velociraptor", Connector.enabled)
        )
    ).all()
    for c in conns:
        adapter = None
        try:
            adapter = isvc.build_adapter(c)
            rows = await adapter.query(
                [
                    (
                        "clients",
                        "SELECT os_info.hostname AS hostname, os_info.fqdn AS fqdn, "
                        "os_info.release AS os, last_ip, last_seen_at FROM clients() LIMIT 5000",
                    )
                ],
                {},
            )
        except Exception as exc:
            log.warning("asset discovery: %s: %s", c.name, str(exc)[:200])
            continue
        finally:
            if adapter is not None:
                await adapter.aclose()
        n = 0
        for r in rows:
            h = norm_host(r.get("fqdn")) or norm_host(r.get("hostname"))
            if h is None:
                continue
            seen = _velo_time(r.get("last_seen_at")) or utcnow()
            ip = str(r.get("last_ip") or "").rsplit(":", 1)[0].strip("[]")
            await observe(
                db,
                h,
                source=f"velociraptor:{c.name}",
                seen_at=seen,
                ips=[ip] if is_ip(ip) else [],
                os=str(r.get("os") or "")[:200] or None,
            )
            n += 1
        out[c.name] = n
    return out


def _velo_time(v: Any) -> datetime | None:
    from datetime import UTC

    try:
        if isinstance(v, (int, float)) and v > 0:
            # microseconds since epoch
            return datetime.fromtimestamp(v / 1_000_000 if v > 1e12 else v, tz=UTC)
        if isinstance(v, str) and v:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except (ValueError, OverflowError, OSError):
        return None
    return None


async def run_discovery(db: AsyncSession) -> dict[str, Any]:
    """One discovery pass (worker): alerts since the last pass; Velociraptor every 6 hours."""
    from vexora.core.settings.models import SystemSetting

    row = await db.get(SystemSetting, _PROGRESS_KEY)
    state: dict[str, Any] = dict(row.value) if row else {}
    now = utcnow()
    since = (
        datetime.fromisoformat(state["alerts_until"])
        if state.get("alerts_until")
        else now - timedelta(days=30)
    )
    result: dict[str, Any] = {"alerts": await discover_from_alerts(db, since)}
    state["alerts_until"] = now.isoformat()
    last_velo = state.get("velociraptor_at")
    if not last_velo or datetime.fromisoformat(last_velo) <= now - VELO_EVERY:
        result["velociraptor"] = await discover_from_velociraptor(db)
        state["velociraptor_at"] = now.isoformat()
    if row is None:
        db.add(SystemSetting(key=_PROGRESS_KEY, value=state))
    else:
        row.value = state
    await db.commit()
    return result


# --------------------------------------------------------------------------- CSV import

CSV_FIELDS = (
    "hostname",
    "ips",
    "os",
    "criticality",
    "environment",
    "owner",
    "business_unit",
    "location",
    "tags",
    "notes",
)
MAX_IMPORT_ROWS = 5000


def parse_csv(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate an import file. Returns the rows and the errors (``line N: …``)."""
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    head = [h.strip().lower() for h in reader.fieldnames or []]
    if "hostname" not in head:
        return [], ["the first line must be a header with at least a 'hostname' column"]
    unknown = [h for h in head if h and h not in CSV_FIELDS]
    if unknown:
        errors.append(f"unknown columns ignored: {', '.join(unknown)}")
    for i, raw in enumerate(reader, start=2):
        if i - 1 > MAX_IMPORT_ROWS:
            errors.append(f"only the first {MAX_IMPORT_ROWS} rows are imported")
            break
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if k}
        h = norm_host(r.get("hostname"))
        if h is None:
            errors.append(f"line {i}: '{r.get('hostname', '')}' is not a host name")
            continue
        item: dict[str, Any] = {"hostname": h}
        if r.get("ips"):
            ips = [x.strip() for x in re.split(r"[;\s|]+", r["ips"]) if x.strip()]
            bad = [x for x in ips if not is_ip(x)]
            if bad:
                errors.append(f"line {i}: not an IP address: {', '.join(bad[:3])}")
                continue
            item["ips"] = ips[:MAX_IPS]
        crit = r.get("criticality", "").lower()
        if crit:
            if crit not in CRITICALITIES:
                errors.append(f"line {i}: criticality must be one of {', '.join(CRITICALITIES)}")
                continue
            item["criticality"] = crit
        env = r.get("environment", "").lower()
        if env:
            if env not in ENVIRONMENTS:
                errors.append(f"line {i}: environment must be one of {', '.join(ENVIRONMENTS)}")
                continue
            item["environment"] = env
        for k in ("os", "owner", "business_unit", "location"):
            if r.get(k):
                item[k] = r[k][:200]
        if r.get("notes"):
            item["notes"] = r["notes"][:4000]
        if r.get("tags"):
            item["tags"] = clean_tags(re.split(r"[;|,]+", r["tags"]))
        rows.append(item)
    return rows, errors


def clean_tags(tags: list[str]) -> list[str]:
    return list(dict.fromkeys(t.strip().lower()[:40] for t in tags if t.strip()))[:20]


async def apply_import(
    db: AsyncSession, rows: list[dict[str, Any]], user_id: Any
) -> dict[str, int]:
    """Create or update assets from validated rows; only the columns present are changed."""
    existing = {
        a.hostname: a
        for a in (
            await db.scalars(select(Asset).where(Asset.hostname.in_([r["hostname"] for r in rows])))
        ).all()
    }
    created = updated = 0
    now = utcnow()
    for r in rows:
        a = existing.get(r["hostname"])
        if a is None:
            a = Asset(
                hostname=r["hostname"],
                short_name=short(r["hostname"]),
                ips=[],
                tags=[],
                sources={},
            )
            db.add(a)
            existing[a.hostname] = a
            created += 1
        else:
            updated += 1
        for k, v in r.items():
            if k == "ips":
                a.ips = list(dict.fromkeys([*v, *(a.ips or [])]))[:MAX_IPS]
            elif k != "hostname":
                setattr(a, k, v)
        a.sources = {**(a.sources or {}), "import": now.isoformat()}
        a.updated_by_id = user_id
    return {"created": created, "updated": updated}
