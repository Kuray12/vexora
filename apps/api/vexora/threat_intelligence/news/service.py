"""Fetch and parse curated security news feeds.

Only the built-in sources below are fetched (admins enable or disable them; no free-form URLs,
so the feature cannot be pointed at internal hosts). Off by default: it needs outbound HTTPS.
XML is parsed with defusedxml (no DTDs, no entity expansion); HTML in summaries is stripped to
plain text; responses are capped at 3 MB.
"""

from __future__ import annotations

import hashlib
import html
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

import httpx
from defusedxml import ElementTree
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow

log = logging.getLogger("vexora.news")

SOURCES: dict[str, dict[str, str]] = {
    "cisa": {
        "name": "CISA advisories",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    },
    "sans_isc": {
        "name": "SANS Internet Storm Center",
        "url": "https://isc.sans.edu/rssfeed_full.xml",
    },
    "bleepingcomputer": {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
    },
    "thehackernews": {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
    },
    "securityweek": {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/"},
    "krebs": {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/"},
}
SETTINGS_KEY = "news_settings"
STATE_KEY = "news_state"
MAX_BYTES = 3_000_000
KEEP_DAYS = 30
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
ATOM = "{http://www.w3.org/2005/Atom}"
_TAG = re.compile(r"<[^>]+>")
_BOILERPLATE = re.compile(r"\s*The post .{0,400}? appeared first on [^.]{1,80}\s*\.?\s*$", re.S)


class NewsSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    enabled: bool = False
    sources: list[str] = Field(default_factory=lambda: ["cisa", "sans_isc", "bleepingcomputer"])
    interval_minutes: int = Field(default=60, ge=30, le=1440)


async def load(db: AsyncSession) -> NewsSettings:
    from vexora.core.settings.models import SystemSetting

    row = await db.get(SystemSetting, SETTINGS_KEY)
    s = NewsSettings.model_validate(row.value if row else {})
    s.sources = [k for k in s.sources if k in SOURCES]
    return s


def _text(v: str | None, limit: int) -> str:
    t = html.unescape(_TAG.sub(" ", v or ""))
    return re.sub(r"\s+", " ", t).strip()[:limit]


def _date(v: str | None) -> datetime | None:
    if not v:
        return None
    v = v.strip()
    try:
        d = parsedate_to_datetime(v)  # RSS (RFC 822)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))  # Atom (RFC 3339)
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def parse(data: bytes) -> list[dict[str, Any]]:
    """Items from an RSS 2.0 or Atom document: title, url, summary, published, CVEs."""
    root = ElementTree.fromstring(data, forbid_dtd=True)
    raw: list[dict[str, Any]] = []
    if root.tag == f"{ATOM}feed":
        for e in root.findall(f"{ATOM}entry"):
            link = next(
                (
                    a.get("href")
                    for a in e.findall(f"{ATOM}link")
                    if a.get("rel", "alternate") == "alternate"
                ),
                None,
            )
            raw.append(
                {
                    "title": e.findtext(f"{ATOM}title"),
                    "url": link,
                    "summary": e.findtext(f"{ATOM}summary") or e.findtext(f"{ATOM}content"),
                    "published": e.findtext(f"{ATOM}published") or e.findtext(f"{ATOM}updated"),
                }
            )
    else:
        for i in root.iter("item"):
            raw.append(
                {
                    "title": i.findtext("title"),
                    "url": i.findtext("link"),
                    "summary": i.findtext("description"),
                    "published": i.findtext("pubDate"),
                }
            )
    items = []
    for it in raw:
        url = (it["url"] or "").strip()
        title = _text(it["title"], 400)
        if not title or not url.startswith("https://") or len(url) > 1000:
            continue
        summary = _BOILERPLATE.sub("", _text(it["summary"], 1600))[:1200]
        items.append(
            {
                "title": title,
                "url": url,
                "summary": summary or None,
                "published_at": _date(it["published"]),
                "cves": sorted({c.upper() for c in CVE_RE.findall(f"{title} {summary}")})[:20],
            }
        )
    return items


async def _get(client: httpx.AsyncClient, url: str) -> bytes:
    async with client.stream("GET", url) as r:
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}")
        if not str(r.url).startswith("https://"):
            raise RuntimeError("redirected away from HTTPS")
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > MAX_BYTES:
                raise RuntimeError("feed larger than 3 MB")
        return bytes(buf)


async def fetch(
    db: AsyncSession, keys: list[str], *, transport: httpx.AsyncBaseTransport | None = None
) -> dict[str, Any]:
    """Fetch the given sources now; returns per-source counts or the error."""
    from vexora.threat_intelligence.news.models import NewsItem

    result: dict[str, Any] = {}
    now = utcnow()
    async with httpx.AsyncClient(
        timeout=20.0,
        follow_redirects=True,
        max_redirects=3,
        headers={
            "User-Agent": "vexora-news/1.0",
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
        },
        transport=transport,
    ) as client:
        for key in keys:
            src = SOURCES.get(key)
            if src is None:
                continue
            try:
                items = parse(await _get(client, src["url"]))
            except Exception as exc:
                result[key] = {"error": str(exc)[:200] or type(exc).__name__}
                continue
            rows = [
                {
                    "id": uuid.uuid4(),
                    "source": key,
                    "url_sha256": hashlib.sha256(i["url"].encode()).hexdigest(),
                    "url": i["url"],
                    "title": i["title"],
                    "summary": i["summary"],
                    "cves": i["cves"],
                    "published_at": min(i["published_at"] or now, now),
                    "fetched_at": now,
                }
                for i in items[:200]
                if (i["published_at"] or now) >= now - timedelta(days=KEEP_DAYS)
            ]
            added = 0
            if rows:
                res = await db.execute(
                    insert(NewsItem).values(rows).on_conflict_do_nothing().returning(NewsItem.id)
                )
                added = len(res.all())
            result[key] = {"items": len(items), "new": added}
    await db.execute(
        delete(NewsItem).where(NewsItem.published_at < now - timedelta(days=KEEP_DAYS))
    )
    await db.commit()
    return result


async def tick(db: AsyncSession) -> None:
    """Worker scheduler hook: fetch when enabled and due, one worker at a time."""
    from vexora.core.settings.models import SystemSetting

    cfg = await load(db)
    if not cfg.enabled or not cfg.sources:
        return
    if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(735201977)")):
        await db.rollback()
        return
    state = await db.get(SystemSetting, STATE_KEY)
    last = (state.value or {}).get("last_fetch") if state else None
    if last and datetime.fromisoformat(last) > utcnow() - timedelta(minutes=cfg.interval_minutes):
        await db.rollback()
        return
    stamp = {"last_fetch": utcnow().isoformat()}
    if state is None:
        db.add(SystemSetting(key=STATE_KEY, value=stamp))
    else:
        state.value = {**(state.value or {}), **stamp}
    await db.commit()  # releases the lock; the stamp keeps other workers away
    result = await fetch(db, cfg.sources)
    state = await db.get(SystemSetting, STATE_KEY)
    if state is not None:
        state.value = {**stamp, "result": result}
        await db.commit()
    log.info("news fetched", extra={"result": result})
