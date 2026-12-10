"""Bundled Sigma rule libraries: import (idempotent, keeps enable state) and metadata.

Each source is a pinned zip that ships inside the image (works offline), checked against
the SHA-256 in its manifest:

- ``sigmahq``: the SigmaHQ release, Detection Rule License 1.1;
- ``agentic``: ThreatDefence Agentic Attack Detections (rules for AI agent attack
  frameworks), MIT License.

Rule authors and the source licence are shown with the rule and with every match.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
import zipfile
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.db.base import utcnow
from vexora.threat_intelligence.detection import sigma
from vexora.threat_intelligence.detection.models import SigmaLibraryRule

log = logging.getLogger(__name__)
BUNDLE_DIR = Path(__file__).parent / "builtin"
SOURCES: dict[str, Path] = {"sigmahq": BUNDLE_DIR, "agentic": BUNDLE_DIR / "agentic"}
DEFAULT_SOURCE = "sigmahq"
SKIP_STATUS = {"deprecated", "unsupported"}
_DEFAULTS: dict[str, dict[str, str]] = {
    "sigmahq": {
        "name": "SigmaHQ rules",
        "short": "SigmaHQ",
        "rule_url": "https://github.com/SigmaHQ/sigma/blob/{commit}/{path}",
        "license_url": "https://github.com/SigmaHQ/Detection-Rule-License",
        "spdx": "DRL-1.1",
    },
}


def manifest(source: str = DEFAULT_SOURCE) -> dict[str, Any]:
    if source not in SOURCES:
        raise KeyError(f"unknown Sigma library source: {source}")
    m = json.loads((SOURCES[source] / "manifest.json").read_text(encoding="utf-8"))
    return {**_DEFAULTS.get(source, {}), "key": source, **m}


def sources() -> list[dict[str, Any]]:
    return [manifest(k) for k in SOURCES]


def rule_url(path: str, source: str = DEFAULT_SOURCE) -> str:
    m = manifest(source)
    return str(m["rule_url"]).format(commit=m["commit"], path=path)


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v if x is not None]


def parse_bundle(
    zip_path: Path | None = None, source: str = DEFAULT_SOURCE
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    m = manifest(source)
    path = zip_path or SOURCES[source] / m["file"]
    data = path.read_bytes()
    if zip_path is None and hashlib.sha256(data).hexdigest() != m["sha256"]:
        raise RuntimeError(f"bundled Sigma library {source} does not match its manifest checksum")
    stats = {"files": 0, "skipped_status": 0, "invalid": 0, "duplicate_id": 0, "imported": 0}
    rows: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(path) as z:
        for name in sorted(z.namelist()):
            if not name.endswith((".yml", ".yaml")):
                continue
            stats["files"] += 1
            text = z.read(name).decode("utf-8", errors="replace")
            try:
                doc = yaml.safe_load(text)
            except yaml.YAMLError:
                stats["invalid"] += 1
                continue
            if not isinstance(doc, dict) or not doc.get("id"):
                stats["invalid"] += 1
                continue
            if str(doc.get("status") or "").lower() in SKIP_STATUS:
                stats["skipped_status"] += 1
                continue
            v = sigma.validate(text)
            if not v.ok:
                stats["invalid"] += 1
                continue
            sid = str(doc["id"])[:64]
            if sid in rows:
                stats["duplicate_id"] += 1
                continue
            support, compiled = sigma.analyze(text)
            rows[sid] = {
                "source": source,
                "sigma_id": sid,
                "title": v.meta["title"] or name,
                "path": name[:400],
                "content": text,
                "upstream_status": (str(doc.get("status")) if doc.get("status") else None),
                "level": v.meta["level"],
                "logsource": v.meta["logsource"],
                "techniques": v.meta["techniques"],
                "tactics": v.meta["tactics"],
                "author": (str(doc.get("author")) if doc.get("author") else None),
                "description": v.meta["description"],
                "falsepositives": _as_list(doc.get("falsepositives"))[:20],
                "references": _as_list(doc.get("references"))[:20],
                "rule_date": str(doc.get("date"))[:16] if doc.get("date") else None,
                "rule_modified": str(doc.get("modified"))[:16] if doc.get("modified") else None,
                "release": m["release"],
                "support": support,
                "compiled": {**compiled, "_compiler": sigma.COMPILER_VERSION},
            }
    stats["imported"] = len(rows)
    return list(rows.values()), stats


async def import_bundle(
    db: AsyncSession, *, force: bool = False, source: str = DEFAULT_SOURCE
) -> dict[str, Any]:
    m = manifest(source)
    mine = SigmaLibraryRule.source == source
    current = await db.scalar(
        select(func.count())
        .select_from(SigmaLibraryRule)
        .where(mine, SigmaLibraryRule.release == m["release"])
    )
    other = await db.scalar(
        select(func.count())
        .select_from(SigmaLibraryRule)
        .where(
            mine,
            SigmaLibraryRule.release != m["release"],
            SigmaLibraryRule.removed_upstream.is_(False),
        )
    )
    stale = await db.scalar(
        select(func.count())
        .select_from(SigmaLibraryRule)
        .where(
            mine,
            SigmaLibraryRule.removed_upstream.is_(False),
            func.coalesce(SigmaLibraryRule.compiled["_compiler"].astext, "0")
            != str(sigma.COMPILER_VERSION),
        )
    )
    if current and not other and not stale and not force:
        return {"source": source, "release": m["release"], "skipped": True, "rules": int(current)}
    rows, stats = parse_bundle(source=source)
    # Sigma ids are global: a rule already owned by another source is not taken over.
    taken = set(
        (
            await db.scalars(
                select(SigmaLibraryRule.sigma_id).where(
                    SigmaLibraryRule.source != source,
                    SigmaLibraryRule.sigma_id.in_([r["sigma_id"] for r in rows]),
                )
            )
        ).all()
    )
    if taken:
        rows = [r for r in rows if r["sigma_id"] not in taken]
        stats["duplicate_id"] += len(taken)
        stats["imported"] = len(rows)
    now = utcnow()
    for i in range(0, len(rows), 200):
        chunk = [
            {"id": uuid.uuid4(), "imported_at": now, "removed_upstream": False, **r}
            for r in rows[i : i + 200]
        ]
        stmt = insert(SigmaLibraryRule).values(chunk)
        keep = {"id", "sigma_id", "source", "enabled", "enabled_by_id", "enabled_at"}
        stmt = stmt.on_conflict_do_update(
            constraint="uq_sigma_library_rules_sigma_id",
            set_={k: getattr(stmt.excluded, k) for k in chunk[0] if k not in keep},
            where=SigmaLibraryRule.source == source,
        )
        await db.execute(stmt)
    ids = [r["sigma_id"] for r in rows]
    removed = await db.execute(
        update(SigmaLibraryRule)
        .where(
            mine,
            SigmaLibraryRule.sigma_id.not_in(ids),
            SigmaLibraryRule.removed_upstream.is_(False),
        )
        .values(removed_upstream=True, enabled=False)
    )
    await db.commit()
    result = {
        "source": source,
        "release": m["release"],
        "skipped": False,
        **stats,
        "removed_upstream": removed.rowcount,
    }
    log.info("sigma library imported", extra=result)
    return result


async def import_all(db: AsyncSession, *, force: bool = False) -> dict[str, dict[str, Any]]:
    return {k: await import_bundle(db, force=force, source=k) for k in SOURCES}
