"""Brand monitoring: find lookalike domains and keep their status current.

Three loops, all run by the worker (``tick``):

* discovery: generate lookalike candidates of every official domain and keep the ones that
  exist in DNS (every 12 hours, or right away after "Scan now");
* certificate transparency: certificates issued for names that contain the brand (hourly);
* checks: DNS, web status (HTTP code, title, redirect) and registration date for every known
  lookalike, every 10 minutes for risky ones and every 30 minutes for the rest.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.threat_intelligence.brand import lookalike as lk
from vexora.threat_intelligence.brand import probe
from vexora.threat_intelligence.brand.models import BrandLookalike, BrandMonitor

log = logging.getLogger(__name__)

DISCOVERY_EVERY = timedelta(hours=12)
CT_EVERY = timedelta(hours=1)
CT_RETRY = timedelta(minutes=15)  # crt.sh is often overloaded
CHECK_RISKY = timedelta(minutes=10)
CHECK_OTHER = timedelta(minutes=30)
CHECK_GONE = timedelta(hours=6)
REGISTRATION_EVERY = timedelta(days=7)
REGISTRATION_RETRY = timedelta(hours=6)
CHECKS_PER_TICK = 40
DNS_PARALLEL = 40
CHECK_PARALLEL = 8
MAX_LOOKALIKES = 2000  # per brand
LOCK = 735201991
LEASE_KEY = "brand_monitor.lease"
LEASE = timedelta(minutes=20)
STATES = {
    "pending": "Not checked yet",
    "live": "Live website",
    "parked": "Parked / for sale",
    "redirect": "Redirects elsewhere",
    "redirect_official": "Redirects to your site",
    "http_error": "Web server error",
    "tls_error": "Invalid TLS certificate",
    "no_web": "No website",
    "private": "Points to a private address",
    "unregistered": "No longer registered",
}
TECHNIQUE_POINTS = {
    "idn-homoglyph": (30, "look-alike characters (IDN)"),
    "homoglyph": (25, "look-alike characters"),
    "omission": (20, "one typo away"),
    "transposition": (20, "one typo away"),
    "replacement": (20, "one typo away"),
    "repetition": (20, "one typo away"),
    "insertion": (18, "one typo away"),
    "vowel-swap": (18, "one typo away"),
    "tld-swap": (20, "your name under another TLD"),
    "brand+word": (18, "your name plus a lure word"),
    "hyphenation": (15, "your name with a hyphen"),
    "addition": (12, "your name plus a character"),
    "ct-typo": (20, "one typo away (seen in CT)"),
    "ct-tld-swap": (20, "your name under another TLD (seen in CT)"),
    "ct-brand-name": (18, "contains your name (seen in CT)"),
    "ct-keyword": (10, "contains a brand keyword (seen in CT)"),
}


def labels(m: BrandMonitor) -> list[str]:
    return sorted({lk.split(d)[0].rsplit(".", 1)[-1] for d in m.domains})


def score(row: BrandLookalike, m: BrandMonitor, now: datetime | None = None) -> None:
    """Risk 0-100 with the reasons, from what is known about the domain."""
    now = now or utcnow()
    pts, why = TECHNIQUE_POINTS.get(row.technique, (10, row.technique))
    reasons = [why]
    if not row.registered:
        row.risk, row.risk_level, row.reasons = 0, "low", ["no longer registered"]
        return
    if row.registered_at:
        age = (now - row.registered_at).days
        if age <= 30:
            pts += 30
            reasons.append(f"registered {max(age, 0)} days ago")
        elif age <= 90:
            pts += 15
            reasons.append(f"registered {age} days ago")
    if row.mx_records:
        pts += 15
        reasons.append("can receive e-mail (MX)")
    if row.web_state == "live":
        pts += 20
        reasons.append("live website")
    elif row.web_state in ("redirect", "tls_error", "http_error"):
        pts += 8
        reasons.append(STATES[row.web_state].lower())
    words = [w.lower() for w in (*labels(m), *m.keywords, m.name) if len(w) >= 4]
    if row.title and any(w in row.title.lower() for w in words):
        pts += 15
        reasons.append("page title names your brand")
    if row.cert_seen_at and (now - row.cert_seen_at).days <= 30:
        pts += 10
        reasons.append("new TLS certificate")
    if row.web_state == "redirect_official":
        pts = min(pts, 10)
        reasons = ["redirects to your official site (probably yours)"]
    elif row.web_state == "parked":
        pts = min(pts, 45)
        reasons.append("parked or for sale")
    pts = max(0, min(100, pts))
    row.risk = pts
    row.risk_level = (
        "critical" if pts >= 80 else "high" if pts >= 60 else "medium" if pts >= 35 else "low"
    )
    row.reasons = reasons


def _history(row: BrandLookalike, change: str) -> None:
    row.history = [{"at": utcnow().isoformat(), "change": change}, *(row.history or [])][:30]


def _next(row: BrandLookalike) -> datetime:
    if not row.registered:
        return utcnow() + CHECK_GONE
    return utcnow() + (CHECK_RISKY if row.risk >= 35 else CHECK_OTHER)


# --------------------------------------------------------------------------- checks


async def gather_facts(row: BrandLookalike, official: list[str], registration_due: bool) -> dict:
    """All network checks for one domain (no database access; safe to run in parallel)."""
    facts: dict[str, Any] = {"dns": await probe.dns_info(row.domain)}
    if facts["dns"]["registered"]:
        facts["web"] = await probe.web_info(row.domain, facts["dns"]["a"], official)
        if registration_due:
            facts["registration"] = await probe.registration(row.domain)
    return facts


def apply(
    row: BrandLookalike, m: BrandMonitor, facts: dict[str, Any], *, notify: list[Any]
) -> None:
    """Store check results on the row, record what changed and re-score."""
    now = utcnow()
    first = row.last_checked_at is None
    old = (row.registered, row.web_state, row.http_status, set(row.a_records), bool(row.mx_records))
    d = facts["dns"]
    row.registered = d["registered"]
    row.a_records, row.mx_records, row.ns_records = d["a"], d["mx"], d["ns"]
    if not row.registered:
        row.web_state, row.http_status, row.title, row.final_url = "unregistered", None, None, None
        row.http_url, row.http_error = None, None
    if "web" in facts:
        w = facts["web"]
        row.web_state, row.http_status = w["state"], w["http_status"]
        row.http_url, row.final_url = w["http_url"], (w["final_url"] or None)
        row.title, row.http_error = w["title"], w["error"]
    if "registration" in facts:
        r = facts["registration"]
        row.registration_checked_at = now
        row.registration_error = r["error"]
        if r["registered_at"] or r["registrar"]:
            row.registered_at = r["registered_at"] or row.registered_at
            row.expires_at = r["expires_at"] or row.expires_at
            row.registrar = r["registrar"] or row.registrar
            row.registration_source = r["source"]
    if not first:
        if old[0] != row.registered:
            _history(row, "registered again" if row.registered else "no longer resolves (NXDOMAIN)")
        if old[1] != row.web_state:
            _history(row, f"{STATES.get(old[1], old[1])} → {STATES.get(row.web_state)}")
        if old[2] != row.http_status and (old[2] or row.http_status):
            _history(row, f"HTTP {old[2] or '—'} → {row.http_status or '—'}")
        if old[3] != set(row.a_records) and row.a_records and old[3]:
            _history(row, f"IP changed to {', '.join(row.a_records[:3])}")
        if not old[4] and row.mx_records:
            _history(row, "mail server (MX) added")
    else:
        _history(row, f"first check: {STATES.get(row.web_state)}")
    before = row.risk_level
    score(row, m, now)
    row.last_checked_at = now
    row.next_check_at = _next(row)
    rank = ("low", "medium", "high", "critical")
    if rank.index(row.risk_level) >= 2 and (first or rank.index(before) < 2):
        notify.append(row)


def registration_due(row: BrandLookalike) -> bool:
    if not row.registered:
        return False
    if row.registration_checked_at is None:
        return True
    wait = REGISTRATION_RETRY if row.registration_error else REGISTRATION_EVERY
    return row.registration_checked_at < utcnow() - wait


async def _notify(db: AsyncSession, m: BrandMonitor, rows: list[BrandLookalike]) -> None:
    from vexora.integrations.notify import service as notify

    for row in rows:
        await notify.safe(
            notify.emit(
                db,
                "brand_lookalike",
                title=f"Lookalike of {row.imitates}: {lk.defang(row.display or row.domain)}",
                severity=row.risk_level,
                path=f"/intel/brand?domain={row.domain}",
                facts=[
                    ("Brand", m.name),
                    ("Risk", f"{row.risk}/100 · " + "; ".join(row.reasons[:4])),
                    ("Status", f"{STATES.get(row.web_state)} (HTTP {row.http_status or '—'})"),
                    (
                        "Registered",
                        row.registered_at.strftime("%Y-%m-%d") if row.registered_at else "unknown",
                    ),
                    ("Registrar", row.registrar),
                ],
            )
        )


async def check_rows(db: AsyncSession, rows: list[BrandLookalike]) -> int:
    """Run the network checks for these rows in parallel, then store the results."""
    if not rows:
        return 0
    monitors = {
        m.id: m
        for m in (
            await db.scalars(
                select(BrandMonitor).where(BrandMonitor.id.in_({r.monitor_id for r in rows}))
            )
        ).all()
    }
    sem = asyncio.Semaphore(CHECK_PARALLEL)

    async def one(row: BrandLookalike) -> dict[str, Any] | None:
        async with sem:
            try:
                return await asyncio.wait_for(
                    gather_facts(row, monitors[row.monitor_id].domains, registration_due(row)),
                    timeout=60,
                )
            except Exception:
                log.warning("brand check failed", extra={"domain": row.domain}, exc_info=True)
                return None

    results = await asyncio.gather(*(one(r) for r in rows))
    notify: list[BrandLookalike] = []
    for row, facts in zip(rows, results, strict=True):
        if facts is None:
            row.next_check_at = utcnow() + CHECK_OTHER
            continue
        apply(row, monitors[row.monitor_id], facts, notify=notify)
    for m in monitors.values():
        hits = [r for r in notify if r.monitor_id == m.id]
        if hits:
            await _notify(db, m, hits)
    await db.commit()
    return len(rows)


# --------------------------------------------------------------------------- discovery


async def _insert(
    db: AsyncSession,
    m: BrandMonitor,
    found: list[dict[str, Any]],
) -> int:
    if not found:
        return 0
    known = int(
        await db.scalar(
            text("SELECT count(*) FROM brand_lookalikes WHERE monitor_id = :m"), {"m": m.id}
        )
        or 0
    )
    room = max(0, MAX_LOOKALIKES - known)
    rows = [
        {
            "id": uuid.uuid4(),
            "monitor_id": m.id,
            "first_seen_at": utcnow(),
            "next_check_at": utcnow(),
            "registered": True,
            "a_records": [],
            "mx_records": [],
            "ns_records": [],
            "web_state": "pending",
            "risk": 0,
            "risk_level": "low",
            "reasons": [],
            "history": [],
            **f,
        }
        for f in found[:room]
    ]
    if not rows:
        return 0
    res = await db.execute(
        insert(BrandLookalike)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["monitor_id", "domain"])
        .returning(BrandLookalike.id)
    )
    return len(res.all())


async def discover(db: AsyncSession, m: BrandMonitor) -> dict[str, Any]:
    """Generate candidates of every official domain and keep those that exist in DNS."""
    cands: dict[str, tuple[str, str | None, str]] = {}
    for off in m.domains:
        for dom, (tech, disp) in lk.candidates(off).items():
            if not lk.is_official(dom, m.domains):
                cands.setdefault(dom, (tech, disp, off))
    known = set(
        (
            await db.scalars(select(BrandLookalike.domain).where(BrandLookalike.monitor_id == m.id))
        ).all()
    )
    todo = [d for d in cands if d not in known]
    r = probe._resolver()
    sem = asyncio.Semaphore(DNS_PARALLEL)

    async def exists(dom: str) -> bool:
        async with sem:
            ns = await probe._query(r, dom, "NS")
            if ns:
                return True
            if ns is None:
                return False
            return bool(await probe._query(r, dom, "A"))

    hits = await asyncio.gather(*(exists(d) for d in todo))
    found = [
        {
            "domain": d,
            "technique": cands[d][0],
            "display": cands[d][1],
            "imitates": cands[d][2],
            "source": "permutation",
        }
        for d, hit in zip(todo, hits, strict=True)
        if hit
    ]
    added = await _insert(db, m, found)
    return {
        "candidates": len(cands),
        "checked": len(todo),
        "registered": len(found),
        "new": added,
        "at": utcnow().isoformat(),
    }


async def ct_discover(db: AsyncSession, m: BrandMonitor) -> dict[str, Any]:
    """Certificates for names that contain the brand, from the CT logs (crt.sh)."""
    words = sorted({w for w in (*labels(m), *m.keywords) if len(w) >= 4})
    found: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for w in words[:5]:
        try:
            names = await probe.ct_search(w)
        except probe.ProbeError as exc:
            errors.append(f"{w}: {exc}")
            continue
        for name, seen in names:
            dom = lk.registrable(name)
            if not dom or lk.is_official(dom, m.domains) or dom in found:
                continue
            why = lk.ct_match(name, labels(m), list(m.keywords))
            if why:
                imitates = min(
                    m.domains, key=lambda o: lk.distance(lk.split(dom)[0], lk.split(o)[0])
                )
                found[dom] = {
                    "domain": dom,
                    "technique": why,
                    "display": None,
                    "imitates": imitates,
                    "source": "ct",
                    "cert_seen_at": seen,
                }
    added = await _insert(db, m, list(found.values()))
    # certificates for names we already track: remember the newest issuance
    for row in (
        await db.scalars(
            select(BrandLookalike).where(
                BrandLookalike.monitor_id == m.id, BrandLookalike.domain.in_(list(found))
            )
        )
    ).all():
        seen = found[row.domain].get("cert_seen_at")
        if seen and (row.cert_seen_at is None or seen > row.cert_seen_at):
            row.cert_seen_at = seen
    return {
        "keywords": words[:5],
        "names": len(found),
        "new": added,
        "errors": errors,
        "at": utcnow().isoformat(),
    }


# --------------------------------------------------------------------------- worker


async def _lease(db: AsyncSession, take: bool) -> bool:
    """A time-limited lease in system settings, so one worker runs brand checks at a time."""
    from vexora.core.settings.models import SystemSetting

    if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": LOCK}):
        await db.rollback()
        return False
    row = await db.get(SystemSetting, LEASE_KEY)
    until = (row.value or {}).get("until") if row else None
    if take and until and datetime.fromisoformat(until) > utcnow():
        await db.rollback()
        return False
    value = {"until": (utcnow() + LEASE).isoformat() if take else None}
    if row is None:
        db.add(SystemSetting(key=LEASE_KEY, value=value))
    else:
        row.value = value
    await db.commit()
    return True


async def tick(db: AsyncSession) -> dict[str, Any]:
    """Worker hook: discovery and CT when due, then the due checks. One worker at a time."""
    if not await _lease(db, True):
        return {"skipped": "another worker holds the lease"}
    out: dict[str, Any] = {}
    try:
        monitors = (
            await db.scalars(select(BrandMonitor).where(BrandMonitor.enabled.is_(True)))
        ).all()
        now = utcnow()
        for m in monitors:
            if m.last_scan_at is None or m.last_scan_at < now - DISCOVERY_EVERY:
                try:
                    m.last_scan = await asyncio.wait_for(discover(db, m), timeout=600)
                except Exception as exc:
                    log.exception("brand discovery failed")
                    await db.rollback()
                    m.last_scan = {"error": type(exc).__name__, "at": utcnow().isoformat()}
                m.last_scan_at = utcnow()
                await db.commit()
            ct_wait = (
                CT_RETRY
                if (m.last_ct or {}).get("errors") or (m.last_ct or {}).get("error")
                else CT_EVERY
            )
            if m.last_ct_at is None or m.last_ct_at < now - ct_wait:
                try:
                    m.last_ct = await asyncio.wait_for(ct_discover(db, m), timeout=300)
                except Exception as exc:
                    log.exception("brand CT search failed")
                    await db.rollback()
                    m.last_ct = {"error": type(exc).__name__, "at": utcnow().isoformat()}
                m.last_ct_at = utcnow()
                await db.commit()
        enabled = [m.id for m in monitors]
        rows: list[BrandLookalike] = []
        if enabled:
            rows = list(
                (
                    await db.scalars(
                        select(BrandLookalike)
                        .where(
                            BrandLookalike.monitor_id.in_(enabled),
                            BrandLookalike.next_check_at <= utcnow(),
                        )
                        .order_by(BrandLookalike.next_check_at)
                        .limit(CHECKS_PER_TICK)
                    )
                ).all()
            )
        out["checked"] = await check_rows(db, rows)
    finally:
        await db.rollback()
        await _lease(db, False)
    return out
