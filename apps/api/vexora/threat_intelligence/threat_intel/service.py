"""Threat intelligence sync and indicator matching."""

from __future__ import annotations

import ipaddress
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import and_, func, literal_column, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.integrations.connectors import tls
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector, ConnectorSyncJob
from vexora.threat_intelligence.threat_intel.adapters import (
    IndicatorIn,
    VTQuotaExceeded,
    normalize,
    parse_time,
    vt_gui_url,
)
from vexora.threat_intelligence.threat_intel.models import CveIntel, Indicator, VirusTotalReport

log = logging.getLogger("vexora.threat_intelligence.threat_intel")

MAX_PAGES = 50
INTEL_PAGES = 40  # separate budget for OpenCTI adversary context per run
OVERLAP = timedelta(minutes=10)
# Sources that look values up (or download catalogues) instead of paging a feed.
LOOKUP_PRODUCTS = ("kev", "epss", "nvd", "abuseipdb", "virustotal")
# Entity type (correlation registry) → indicator types it can match.
ENTITY_TO_INDICATOR = {
    "ip": ("ip",),
    "domain": ("domain",),
    "host": ("domain",),
    "url": ("url",),
    "file_hash": ("file_hash",),
    "user": ("email",),
}


async def sync(
    db: AsyncSession, c: Connector, *, trigger: str = "schedule", adapter: Any = None
) -> ConnectorSyncJob:
    from vexora.integrations.connectors import service as isvc

    spec = isvc.spec_of(c)
    cfg = spec.config_model.model_validate(c.config)
    job = ConnectorSyncJob(
        id=uuid.uuid4(),
        connector_id=c.id,
        status="running",
        trigger=trigger,
        cursor_before=dict(c.cursor or {}),
    )
    db.add(job)
    await db.commit()
    started = utcnow()
    since = (
        datetime.fromisoformat(c.cursor["since"]) - OVERLAP
        if c.cursor.get("since")
        else started - timedelta(hours=cfg.initial_lookback_hours)
    )
    committed = dict.fromkeys(isvc.COUNTERS, 0)
    own = adapter is None
    try:
        adapter = adapter or isvc.build_adapter(c)
        if c.product == "kev":
            await _sync_kev(db, adapter, job)
        elif c.product == "epss":
            await _sync_epss(db, adapter, job)
        elif c.product == "nvd":
            await _sync_nvd(db, c, adapter, job)
        elif c.product == "abuseipdb":
            await _sync_abuseipdb(db, c, adapter, job, cfg)
        elif c.product == "virustotal":
            await _sync_virustotal(db, c, adapter, job, cfg)
        else:
            # Resume an unfinished backlog with the same filter, from the page where it stopped.
            resume = (c.cursor or {}).get("resume") or None
            token: Any = resume["token"] if resume else None
            if resume:
                since = datetime.fromisoformat(resume["since"])
            while job.pages < MAX_PAGES:
                items, token = await adapter.fetch(since, token)
                job.pages += 1
                job.fetched += len(items)
                new, updated = await upsert_indicators(db, c.id, items)
                job.inserted += new
                job.duplicates += updated
                await db.commit()
                committed = {k: getattr(job, k) for k in isvc.COUNTERS}
                if token is None:
                    break
            backlog_started = resume["started"] if resume else started.isoformat()
            if token is not None:  # page limit reached: never advance past unread data
                c.cursor = {
                    **(c.cursor or {}),
                    "resume": {
                        "token": token,
                        "since": since.isoformat(),
                        "started": backlog_started,
                    },
                }
            else:
                c.cursor = {
                    **{k: v for k, v in (c.cursor or {}).items() if k != "resume"},
                    "since": backlog_started,
                }
        if c.product == "opencti" and getattr(cfg, "import_actors", False):
            from vexora.threat_intelligence.threat_intel import opencti_intel

            await opencti_intel.sync_stages(db, c, adapter, job, job.pages + INTEL_PAGES)
        if c.product in LOOKUP_PRODUCTS:
            c.cursor = {**(c.cursor or {}), "since": started.isoformat()}
        c.last_success_at, c.consecutive_failures, c.health, c.last_error = (
            utcnow(),
            0,
            "healthy",
            None,
        )
        backlog = bool((c.cursor or {}).get("resume")) or any(
            st.get("resume") for st in ((c.cursor or {}).get("intel") or {}).values()
        )
        c.next_sync_at = utcnow() + timedelta(seconds=60 if backlog else c.sync_interval_seconds)
        job.status = "succeeded"
    except (ConnectorError, tls.TLSPinMismatch, crypto.DecryptionError) as exc:
        await isvc._recover(db, c, job, committed)
        job.status, job.error = "failed", str(exc)[:1000]
        isvc._failed(c, str(exc))
    except Exception as exc:
        log.exception("threat intel sync crashed", extra={"connector": str(c.id)})
        await isvc._recover(db, c, job, committed)
        job.status, job.error = "failed", f"internal error: {type(exc).__name__}"
        isvc._failed(c, job.error)
    finally:
        if own and adapter is not None:
            await adapter.aclose()
    c.last_sync_at = utcnow()
    job.finished_at = utcnow()
    job.cursor_after = dict(c.cursor or {})
    db.add(job)
    db.add(c)
    await db.commit()
    return job


async def upsert_indicators(
    db: AsyncSession, connector_id: uuid.UUID, items: list[IndicatorIn]
) -> tuple[int, int]:
    """Insert or refresh indicators; returns (new, updated)."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for i in items:  # one row per (type, key) per batch
        rows[(i.type, i.key)] = {
            "id": uuid.uuid4(),
            "connector_id": connector_id,
            "type": i.type,
            "key": i.key,
            "value": i.value,
            "threat": i.threat,
            "tags": i.tags,
            "confidence": i.confidence,
            "tlp": i.tlp,
            "description": i.description,
            "source_ref": i.source_ref,
            "first_seen": i.first_seen,
            "last_seen": i.last_seen,
            "expires_at": i.expires_at,
            "updated_at": utcnow(),
        }
    if not rows:
        return 0, 0
    stmt = insert(Indicator).values(list(rows.values()))
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        constraint="uq_ti_indicators_source_value",
        set_={
            "threat": ex.threat,
            "tags": ex.tags,
            "confidence": ex.confidence,
            "tlp": ex.tlp,
            "description": ex.description,
            "source_ref": ex.source_ref,
            "last_seen": func.greatest(Indicator.last_seen, ex.last_seen),
            "expires_at": ex.expires_at,
            "updated_at": ex.updated_at,
        },
    ).returning(literal_column("(xmax = 0)"))
    flags = (await db.execute(stmt)).scalars().all()
    new = sum(1 for f in flags if f)
    return new, len(flags) - new


async def _sync_kev(db: AsyncSession, adapter: Any, job: ConnectorSyncJob) -> None:
    catalog = await adapter.catalog()
    job.pages, job.fetched = 1, len(catalog)
    now = utcnow()
    rows = [
        {
            "cve": v["cveID"],
            "kev": True,
            "kev_date_added": parse_time(v.get("dateAdded")),
            "kev_due_date": parse_time(v.get("dueDate")),
            "kev_ransomware": str(v.get("knownRansomwareCampaignUse") or "")[:32] or None,
            "kev_name": str(v.get("vulnerabilityName") or "")[:500] or None,
            "kev_vendor_product": f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()[
                :300
            ]
            or None,
            "kev_required_action": v.get("requiredAction"),
            "updated_at": now,
            "extra": {},
        }
        for v in catalog
    ]
    for i in range(0, len(rows), 1000):
        stmt = insert(CveIntel).values(rows[i : i + 1000])
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            index_elements=["cve"],
            set_={
                k: getattr(ex, k)
                for k in (
                    "kev",
                    "kev_date_added",
                    "kev_due_date",
                    "kev_ransomware",
                    "kev_name",
                    "kev_vendor_product",
                    "kev_required_action",
                    "updated_at",
                )
            },
        ).returning(literal_column("(xmax = 0)"))
        flags = (await db.execute(stmt)).scalars().all()
        job.inserted += sum(1 for f in flags if f)
        job.duplicates += sum(1 for f in flags if not f)
    # Entries removed from the catalogue are no longer flagged as known exploited.
    await db.execute(
        update(CveIntel)
        .where(CveIntel.kev.is_(True), CveIntel.cve.notin_([r["cve"] for r in rows]))
        .values(kev=False, updated_at=now)
    )
    await db.commit()


async def _sync_epss(db: AsyncSession, adapter: Any, job: ConnectorSyncJob) -> None:
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

    cves = set((await db.scalars(select(VulnerabilityFinding.cve).distinct())).all())
    cves |= set((await db.scalars(select(CveIntel.cve).where(CveIntel.kev.is_(True)))).all())
    scores = await adapter.scores(sorted(cves))
    job.pages, job.fetched = max(1, len(cves) // 100 + 1), len(scores)
    now = utcnow()
    rows = []
    for s in scores:
        try:
            rows.append(
                {
                    "cve": s["cve"],
                    "kev": False,
                    "epss": float(s["epss"]),
                    "epss_percentile": float(s["percentile"]),
                    "epss_date": parse_time(s.get("date")),
                    "updated_at": now,
                    "extra": {},
                }
            )
        except (KeyError, TypeError, ValueError):
            continue
    for i in range(0, len(rows), 1000):
        stmt = insert(CveIntel).values(rows[i : i + 1000])
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            index_elements=["cve"],
            set_={
                "epss": ex.epss,
                "epss_percentile": ex.epss_percentile,
                "epss_date": ex.epss_date,
                "updated_at": ex.updated_at,
            },
        ).returning(literal_column("(xmax = 0)"))
        flags = (await db.execute(stmt)).scalars().all()
        job.inserted += sum(1 for f in flags if f)
        job.duplicates += sum(1 for f in flags if not f)
    await db.commit()


def _pairs(entities: list[dict[str, str]]) -> list[tuple[str, str]]:
    out = set()
    for e in entities:
        v = str(e.get("value") or "").strip().lower().rstrip(".")
        for t in ENTITY_TO_INDICATOR.get(e.get("type", ""), ()):
            if v and (t != "email" or "@" in v):
                out.add((t, v))
    return sorted(out)


async def matches_for(db: AsyncSession, entities: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Unexpired indicators equal to any of these entities, with their source."""
    pairs = _pairs(entities)
    if not pairs:
        return []
    now = utcnow()
    rows = (
        await db.execute(
            select(Indicator, Connector.name, Connector.product)
            .join(Connector, Connector.id == Indicator.connector_id)
            .where(
                tuple_(Indicator.type, Indicator.key).in_(pairs),
                or_(Indicator.expires_at.is_(None), Indicator.expires_at > now),
            )
            .order_by(Indicator.last_seen.desc().nulls_last())
            .limit(100)
        )
    ).all()
    attribution = await attribution_for(db, [(i.connector_id, i.source_ref) for i, _, _ in rows])
    return [
        {
            "indicator": {
                "id": i.id,
                "type": i.type,
                "value": i.value,
                "threat": i.threat,
                "tags": i.tags,
                "confidence": i.confidence,
                "tlp": i.tlp,
                "source_ref": i.source_ref,
                "first_seen": i.first_seen,
                "last_seen": i.last_seen,
                "expires_at": i.expires_at,
            },
            "source": {"name": name, "product": product},
            "attributed_to": attribution.get((i.connector_id, i.source_ref), []),
        }
        for i, name, product in rows
    ]


async def ti_available(db: AsyncSession) -> bool:
    """A healthy indicator source synced within 2 days (KEV/EPSS do not count)."""
    return bool(
        await db.scalar(
            select(Connector.id)
            .where(
                Connector.kind == "threat_intel",
                Connector.enabled.is_(True),
                Connector.health == "healthy",
                Connector.product.notin_(["kev", "epss"]),
                Connector.last_success_at >= utcnow() - timedelta(days=2),
            )
            .limit(1)
        )
    )


def entity_match_condition(entity_type_col: Any, entity_key_col: Any) -> Any:
    """SQL condition joining the entity registry to indicators."""
    return or_(
        *[
            and_(entity_type_col == et, Indicator.type == it, Indicator.key == entity_key_col)
            for et, its in ENTITY_TO_INDICATOR.items()
            for it in its
        ]
    )


# --------------------------------------------------------------------------- NVD

NVD_FIELDS = (
    "nvd_cvss_score",
    "nvd_cvss_version",
    "nvd_cvss_vector",
    "nvd_severity",
    "nvd_cwe",
    "nvd_description",
    "nvd_status",
    "nvd_published",
    "nvd_last_modified",
    "nvd_references",
)


async def _known_cves(db: AsyncSession) -> set[str]:
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

    found = set((await db.scalars(select(VulnerabilityFinding.cve).distinct())).all())
    return found | set((await db.scalars(select(CveIntel.cve).where(CveIntel.kev.is_(True)))).all())


async def _upsert_nvd(db: AsyncSession, records: list[dict[str, Any]]) -> tuple[int, int]:
    if not records:
        return 0, 0
    now = utcnow()
    rows = [
        {
            "kev": False,
            "extra": {},
            "updated_at": now,
            "nvd_fetched_at": now,
            "nvd_cwe": [],
            "nvd_references": [],
            **r,
        }
        for r in records
    ]
    stmt = insert(CveIntel).values(rows)
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=["cve"],
        set_={
            **{k: getattr(ex, k) for k in NVD_FIELDS},
            "nvd_fetched_at": ex.nvd_fetched_at,
            "updated_at": ex.updated_at,
        },
    ).returning(literal_column("(xmax = 0)"))
    flags = (await db.execute(stmt)).scalars().all()
    new = sum(1 for f in flags if f)
    return new, len(flags) - new


async def _sync_nvd(db: AsyncSession, c: Connector, adapter: Any, job: ConnectorSyncJob) -> None:
    """Incremental changes since the last run, then a bounded backfill of CVEs not yet enriched."""
    from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

    known = await _known_cves(db)
    now = utcnow()
    last = (c.cursor or {}).get("since")
    if last and known:
        start = max(datetime.fromisoformat(last) - OVERLAP, now - timedelta(days=119))
        idx: int | None = 0
        while idx is not None and job.pages < 10:
            items, idx = await adapter.modified(start, now, idx)
            job.pages += 1
            job.fetched += len(items)
            new, upd = await _upsert_nvd(db, [i for i in items if i["cve"] in known])
            job.inserted, job.duplicates = job.inserted + new, job.duplicates + upd
            await db.commit()
    # Backfill: most relevant first (known exploited, then worst severity on your assets).
    sev = func.max(_sev_rank(VulnerabilityFinding.severity))
    pending = list(
        (
            await db.execute(
                select(VulnerabilityFinding.cve, sev)
                .outerjoin(CveIntel, CveIntel.cve == VulnerabilityFinding.cve)
                .where(CveIntel.nvd_fetched_at.is_(None))
                .group_by(VulnerabilityFinding.cve)
                .order_by(sev.desc(), VulnerabilityFinding.cve)
                .limit(400)
            )
        ).all()
    )
    kev_pending = list(
        (
            await db.scalars(
                select(CveIntel.cve)
                .where(CveIntel.kev.is_(True), CveIntel.nvd_fetched_at.is_(None))
                .limit(400)
            )
        ).all()
    )
    order = list(dict.fromkeys(kev_pending + [r[0] for r in pending]))
    budget = 400 if adapter.has_key else 40
    records, missing = [], []
    for cve in order[:budget]:
        rec = await adapter.by_cve(cve)
        job.pages += 1
        if rec:
            records.append(rec)
        else:
            missing.append(cve)
        if len(records) >= 50:
            new, upd = await _upsert_nvd(db, records)
            job.inserted, job.duplicates = job.inserted + new, job.duplicates + upd
            job.fetched += len(records)
            records = []
            await db.commit()
    new, upd = await _upsert_nvd(db, records)
    job.inserted, job.duplicates, job.fetched = (
        job.inserted + new,
        job.duplicates + upd,
        job.fetched + len(records),
    )
    if missing:  # remember "not in NVD" so they are not requested every run
        await _upsert_nvd(db, [{"cve": m, "nvd_status": "not_found"} for m in missing])
    c.cursor = {**(c.cursor or {}), "nvd_backlog": max(0, len(order) - budget)}
    await db.commit()


def _sev_rank(col: Any) -> Any:
    from sqlalchemy import case

    return case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=col, else_=0)


# --------------------------------------------------------------------------- AbuseIPDB


async def _sync_abuseipdb(
    db: AsyncSession, c: Connector, adapter: Any, job: ConnectorSyncJob, cfg: Any
) -> None:
    import ipaddress

    from vexora.soc_operations.correlation.models import Entity
    from vexora.threat_intelligence.threat_intel.adapters import normalize
    from vexora.threat_intelligence.threat_intel.models import IpReputation

    now = utcnow()
    cursor = dict(c.cursor or {})
    last_bl = cursor.get("blacklist_at")
    if cfg.import_blacklist and (
        not last_bl or now - datetime.fromisoformat(last_bl) >= timedelta(hours=20)
    ):
        items = await adapter.blacklist(cfg.blacklist_min_confidence)
        for (
            i
        ) in items:  # entries drop out of the list over time; let them expire unless re-published
            i.expires_at = now + timedelta(hours=48)
        job.pages += 1
        job.fetched += len(items)
        for k in range(0, len(items), 1000):
            new, upd = await upsert_indicators(db, c.id, items[k : k + 1000])
            job.inserted, job.duplicates = job.inserted + new, job.duplicates + upd
        cursor["blacklist_at"] = now.isoformat()
        await db.commit()
    if cfg.check_observed_ips:
        recent = (
            await db.scalars(
                select(Entity.value)
                .where(Entity.type == "ip", Entity.last_seen >= now - timedelta(days=7))
                .order_by(Entity.last_seen.desc())
                .limit(2000)
            )
        ).all()
        fresh = set(
            (
                await db.scalars(
                    select(IpReputation.ip).where(
                        IpReputation.connector_id == c.id,
                        IpReputation.checked_at >= now - timedelta(hours=24),
                    )
                )
            ).all()
        )
        todo = []
        for v in recent:
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                continue
            if ip.is_global and ip.compressed not in fresh:
                todo.append(ip.compressed)
        checked = 0
        for ip in todo[: cfg.max_checks_per_sync]:
            d = await adapter.check(ip)
            checked += 1
            score = d.get("abuseConfidenceScore")
            row = {
                "connector_id": c.id,
                "ip": ip,
                "score": score,
                "total_reports": d.get("totalReports"),
                "country": (d.get("countryCode") or None),
                "isp": (d.get("isp") or "")[:255] or None,
                "usage_type": (d.get("usageType") or "")[:128] or None,
                "domain": (d.get("domain") or "")[:255] or None,
                "whitelisted": d.get("isWhitelisted"),
                "last_reported_at": parse_time(d.get("lastReportedAt")),
                "checked_at": now,
            }
            stmt = insert(IpReputation).values(row)
            await db.execute(
                stmt.on_conflict_do_update(
                    index_elements=["connector_id", "ip"],
                    set_={
                        k: getattr(stmt.excluded, k) for k in row if k not in ("connector_id", "ip")
                    },
                )
            )
            if (
                isinstance(score, int)
                and score >= cfg.indicator_threshold
                and (n := normalize("ip", ip))
            ):
                await upsert_indicators(
                    db,
                    c.id,
                    [
                        IndicatorIn(
                            *n,
                            threat=f"AbuseIPDB reputation {score}% "
                            f"({d.get('totalReports', 0)} reports)",
                            confidence=score,
                            tlp="tlp:clear",
                            source_ref=f"abuseipdb/{ip}",
                            last_seen=row["last_reported_at"],
                            expires_at=now + timedelta(days=7),
                        )
                    ],
                )
        job.fetched += checked
        cursor["checks_last_run"] = checked
        cursor["checks_pending"] = max(0, len(todo) - checked)
        await db.commit()
    c.cursor = cursor


# --------------------------------------------------------------------------- VirusTotal

# Names that only resolve inside a network: never sent to VirusTotal.
PRIVATE_SUFFIXES = (
    ".local",
    ".lan",
    ".internal",
    ".intranet",
    ".corp",
    ".home",
    ".localdomain",
    ".home.arpa",
    ".in-addr.arpa",
    ".ip6.arpa",
)


def _vt_candidate(typ: str, value: str) -> tuple[str, str, str] | None:
    """(type, key, value) for an entity worth a VirusTotal lookup, or None."""
    n = normalize(typ, value)
    if n is None:
        return None
    if typ == "ip" and not ipaddress.ip_address(n[2]).is_global:
        return None
    if typ == "domain" and n[1].endswith(PRIVATE_SUFFIXES):
        return None
    if typ == "url":
        host = (httpx.URL(n[2]).host or "").lower()
        try:
            if not ipaddress.ip_address(host).is_global:
                return None
        except ValueError:
            if not host or "." not in host or host.endswith(PRIVATE_SUFFIXES):
                return None
    return n


async def _sync_virustotal(
    db: AsyncSession, c: Connector, adapter: Any, job: ConnectorSyncJob, cfg: Any
) -> None:
    """Look up recent alert observables, newest first, within the key's quota."""
    from vexora.soc_operations.correlation.models import Entity

    now = utcnow()
    cursor = dict(c.cursor or {})
    today = now.date().isoformat()
    used = cursor.get("lookups_today", 0) if cursor.get("day") == today else 0
    budget = min(cfg.lookups_per_sync, max(0, cfg.daily_quota - used))
    types = [
        t
        for t, on in (
            ("ip", cfg.check_ips),
            ("domain", cfg.check_domains),
            ("file_hash", cfg.check_hashes),
            ("url", cfg.check_urls),
        )
        if on
    ]
    todo: list[tuple[str, str, str]] = []
    if budget and types:
        fresh = set(
            (
                await db.execute(
                    select(VirusTotalReport.type, VirusTotalReport.key).where(
                        VirusTotalReport.connector_id == c.id,
                        VirusTotalReport.checked_at >= now - timedelta(hours=cfg.recheck_hours),
                    )
                )
            ).all()
        )
        recent = (
            await db.execute(
                select(Entity.type, Entity.value)
                .where(Entity.type.in_(types), Entity.last_seen >= now - timedelta(days=7))
                .order_by(Entity.last_seen.desc())
                .limit(5000)
            )
        ).all()
        seen: set[tuple[str, str]] = set()
        for typ, value in recent:
            n = _vt_candidate(typ, value)
            if n and (n[0], n[1]) not in fresh and (n[0], n[1]) not in seen:
                seen.add((n[0], n[1]))
                todo.append(n)
    looked_up = 0
    quota_hit = False
    for typ, key, value in todo[:budget]:
        try:
            report = await adapter.lookup(typ, value)
        except VTQuotaExceeded:
            quota_hit = True
            break
        looked_up += 1
        row = {
            "connector_id": c.id,
            "type": typ,
            "key": key,
            "value": value[:2048],
            "malicious": None,
            "suspicious": None,
            "harmless": None,
            "undetected": None,
            "reputation": None,
            "label": None,
            "tags": [],
            "country": None,
            "owner": None,
            "last_analysis_at": None,
            **report,
            "checked_at": now,
        }
        stmt = insert(VirusTotalReport).values(row)
        await db.execute(
            stmt.on_conflict_do_update(
                index_elements=["connector_id", "type", "key"],
                set_={
                    k: getattr(stmt.excluded, k)
                    for k in row
                    if k not in ("connector_id", "type", "key")
                },
            )
        )
        malicious = report.get("malicious") or 0
        if malicious >= cfg.malicious_threshold:
            engines = sum(
                report.get(k) or 0 for k in ("malicious", "suspicious", "harmless", "undetected")
            )
            label = f", {report['label']}" if report.get("label") else ""
            await upsert_indicators(
                db,
                c.id,
                [
                    IndicatorIn(
                        typ,
                        key,
                        value,
                        threat=f"VirusTotal: {malicious}/{engines} engines malicious{label}",
                        tags=report.get("tags") or [],
                        confidence=min(100, round(100 * malicious / engines)) if engines else None,
                        source_ref=f"virustotal/{typ}/{key}"[:512],
                        last_seen=report.get("last_analysis_at"),
                        expires_at=now + timedelta(days=7),
                    )
                ],
            )
        await db.commit()
    job.fetched += looked_up
    cursor.update(
        day=today,
        lookups_today=used + looked_up,
        lookups_last_run=looked_up,
        pending=max(0, len(todo) - looked_up),
    )
    if quota_hit:
        cursor["quota_exceeded_at"] = now.isoformat()
    c.cursor = cursor


async def virustotal_for(db: AsyncSession, entities: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Stored VirusTotal reports for these entities (no lookup is made here)."""
    keys = {
        (n[0], n[1])
        for e in entities
        if e.get("type") in ("ip", "domain", "url", "file_hash")
        and (n := normalize(e["type"], e.get("value")))
    }
    if not keys:
        return []
    rows = (
        await db.execute(
            select(VirusTotalReport, Connector.name)
            .join(Connector, Connector.id == VirusTotalReport.connector_id)
            .where(tuple_(VirusTotalReport.type, VirusTotalReport.key).in_(list(keys)))
            .order_by(VirusTotalReport.malicious.desc().nulls_last())
        )
    ).all()
    return [
        {
            "type": r.type,
            "value": r.value,
            "source": name,
            "found": r.found,
            "malicious": r.malicious,
            "suspicious": r.suspicious,
            "harmless": r.harmless,
            "undetected": r.undetected,
            "reputation": r.reputation,
            "label": r.label,
            "tags": r.tags,
            "country": r.country,
            "owner": r.owner,
            "last_analysis_at": r.last_analysis_at,
            "checked_at": r.checked_at,
            "url": vt_gui_url(r.type, r.value),
        }
        for r, name in rows
    ]


async def reputation_for(db: AsyncSession, ips: list[str]) -> list[dict[str, Any]]:
    from vexora.threat_intelligence.threat_intel.models import IpReputation

    keys = sorted({i.strip().lower() for i in ips if i})
    if not keys:
        return []
    rows = (
        await db.execute(
            select(IpReputation, Connector.name)
            .join(Connector, Connector.id == IpReputation.connector_id)
            .where(IpReputation.ip.in_(keys))
        )
    ).all()
    return [
        {
            "ip": r.ip,
            "source": n,
            "score": r.score,
            "total_reports": r.total_reports,
            "country": r.country,
            "isp": r.isp,
            "usage_type": r.usage_type,
            "whitelisted": r.whitelisted,
            "last_reported_at": r.last_reported_at,
            "checked_at": r.checked_at,
        }
        for r, n in rows
    ]


async def attribution_for(
    db: AsyncSession, refs: list[tuple[uuid.UUID, str | None]]
) -> dict[tuple[uuid.UUID, str], list[dict[str, Any]]]:
    """Actors/campaigns/malware the source links to these indicators ('indicates')."""
    from vexora.threat_intelligence.threat_intel.models import IndicatorActor, ThreatActor

    keys = list({(c, r) for c, r in refs if r})
    if not keys:
        return {}
    rows = (
        await db.execute(
            select(IndicatorActor.connector_id, IndicatorActor.indicator_ref, ThreatActor)
            .join(
                ThreatActor,
                and_(
                    ThreatActor.connector_id == IndicatorActor.connector_id,
                    ThreatActor.source_ref == IndicatorActor.actor_ref,
                ),
            )
            .where(tuple_(IndicatorActor.connector_id, IndicatorActor.indicator_ref).in_(keys))
        )
    ).all()
    out: dict[tuple[uuid.UUID, str], list[dict[str, Any]]] = {}
    for cid, ref, a in rows:
        out.setdefault((cid, ref), []).append({"id": a.id, "name": a.name, "kind": a.kind})
    return out
