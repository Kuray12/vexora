"""Update channel: check the signed feed, request installs, accept offline bundles.

The platform only makes *outbound* HTTPS requests to the feed (and the updater pulls
images from the registry). Nothing needs inbound access to the client environment.

Installing is done by the **updater agent** (apps/updater), a separate container with
Docker access. The API and the updater share a directory (``VEXORA_UPDATES_DIR``):

    jobs/<id>.json       install requests written by the API (signed release inside)
    status/<id>.json     progress written by the updater (steps, result, rollback)
    bundles/<id>.tar     uploaded offline bundles (air-gapped installations)
    updater.json         updater heartbeat (version, last seen)

Without the updater, the page still shows available updates and the exact commands to
run (docs/10-maintenance-and-updates.md).
"""

from __future__ import annotations

import asyncio
import json
import os
import tarfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

import vexora
from vexora.api.context import Actor
from vexora.api.errors import Conflict, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.settings import service as settings
from vexora.core.settings.models import SystemSetting
from vexora.core.system import releases
from vexora.db.base import utcnow

STATUS_KEY = "update_status"
MAX_FEED_BYTES = 2_000_000


def updates_dir() -> Path:
    return Path(os.environ.get("VEXORA_UPDATES_DIR", "/updates"))


def feed_url(channel: str) -> str | None:
    base = os.environ.get("VEXORA_UPDATE_FEED_URL", "").strip().rstrip("/")
    return f"{base}/{channel}.json" if base else None


def updater_state() -> dict[str, Any]:
    f = updates_dir() / "updater.json"
    try:
        hb = json.loads(f.read_text(encoding="utf-8"))
        seen = datetime.fromisoformat(hb["at"])
        return {"installed": True, "online": utcnow() - seen < timedelta(minutes=3), **hb}
    except (OSError, ValueError, KeyError):
        return {"installed": False, "online": False}


async def fetch_feed(url: str) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise releases.ReleaseError("the update feed must use https://")
    async with httpx.AsyncClient(
        timeout=20, follow_redirects=False, headers={"User-Agent": f"vexora/{vexora.__version__}"}
    ) as c:
        r = await c.get(url)
    if r.status_code != 200:
        raise releases.ReleaseError(f"update feed returned HTTP {r.status_code}")
    if len(r.content) > MAX_FEED_BYTES:
        raise releases.ReleaseError("update feed is too large")
    data = r.json()
    if not isinstance(data, dict):
        raise releases.ReleaseError("update feed is not a JSON object")
    return data


async def _save_status(db: AsyncSession, value: dict[str, Any]) -> None:
    row = await db.get(SystemSetting, STATUS_KEY)
    if row is None:
        db.add(SystemSetting(key=STATUS_KEY, value=value))
    else:
        row.value = value
    await db.commit()


async def status(db: AsyncSession) -> dict[str, Any]:
    row = await db.get(SystemSetting, STATUS_KEY)
    cfg = (await settings.load(db)).updates
    return {
        "current_version": vexora.__version__,
        "channel": cfg.channel,
        "feed_configured": feed_url(cfg.channel) is not None,
        "trusted_keys": sorted(releases.trusted_keys()),
        "updater": updater_state(),
        "last_check": row.value if row else None,
        "jobs": jobs(),
        "policy": cfg.model_dump(),
    }


async def check(db: AsyncSession, fetch: Any = None) -> dict[str, Any]:
    cfg = (await settings.load(db)).updates
    url = feed_url(cfg.channel)
    result: dict[str, Any] = {"checked_at": utcnow().isoformat(), "channel": cfg.channel}
    if url is None:
        result["error"] = "No update feed is configured (VEXORA_UPDATE_FEED_URL)."
    else:
        try:
            feed = await (fetch or fetch_feed)(url)
            result |= releases.plan(feed, vexora.__version__)
        except (releases.ReleaseError, httpx.HTTPError, ValueError) as exc:
            result["error"] = str(exc)[:300]
    await _save_status(db, result)
    return result


# --------------------------------------------------------------------------- install jobs


def jobs(limit: int = 20) -> list[dict[str, Any]]:
    root = updates_dir()
    out = []
    for f in (
        sorted((root / "jobs").glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[
            :limit
        ]
        if (root / "jobs").is_dir()
        else []
    ):
        try:
            job = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        st = root / "status" / f.name
        try:
            job["status"] = json.loads(st.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            job["status"] = {"state": "queued", "steps": []}
        job.pop("release", None)  # the signed blob is not needed in listings
        out.append(job)
    return out


def _active_job() -> dict[str, Any] | None:
    return next((j for j in jobs() if j["status"].get("state") in ("queued", "running")), None)


def _write_job(
    signed: dict[str, Any],
    manifest: releases.Manifest,
    actor: Actor,
    source: str,
    bundle: str | None = None,
) -> dict[str, Any]:
    root = updates_dir()
    try:
        (root / "jobs").mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Conflict(
            "The updates directory is not available: install the updater agent "
            "(docs/10-maintenance-and-updates.md).",
            code="updater_missing",
        ) from exc
    if _active_job():
        raise Conflict("An update is already in progress.", code="update_running")
    job = {
        "id": uuid.uuid4().hex,
        "version": manifest.version,
        "from_version": vexora.__version__,
        "severity": manifest.severity,
        "source": source,
        "bundle": bundle,
        "requested_by": actor.label,
        "requested_at": datetime.now(UTC).isoformat(),
        "release": signed,
    }
    tmp = root / "jobs" / f".{job['id']}.tmp"
    tmp.write_text(json.dumps(job), encoding="utf-8")
    tmp.replace(root / "jobs" / f"{job['id']}.json")  # atomic: the updater never sees half
    return {k: v for k, v in job.items() if k != "release"}


async def request_install(db: AsyncSession, actor: Actor, version: str) -> dict[str, Any]:
    row = await db.get(SystemSetting, STATUS_KEY)
    nxt = (row.value or {}).get("next_signed") if row else None
    if not nxt or (nxt.get("manifest") or {}).get("version") != version:
        raise ValidationFailed("That version is not the installable update; check again.")
    manifest = releases.verify(nxt)  # re-verify: never trust stored state blindly
    if not releases.newer(manifest.version, vexora.__version__):
        raise Conflict(f"{manifest.version} is not newer than the running version.")
    if not updater_state()["online"]:
        raise Conflict(
            "The updater agent is not running; see the manual update steps.", code="updater_offline"
        )
    job = _write_job(nxt, manifest, actor, "online")
    audit.record(
        db,
        category="configuration",
        action="system.update_requested",
        actor=actor,
        details={
            "version": manifest.version,
            "from": vexora.__version__,
            "severity": manifest.severity,
            "job": job["id"],
        },
    )
    await db.commit()
    return job


def _read_bundle(path: Path) -> tuple[dict[str, Any], releases.Manifest]:
    """Validate an offline bundle (tar with release.json and images.tar); delete it if bad."""
    try:
        try:
            with tarfile.open(path) as tar:
                if not {"release.json", "images.tar"} <= set(tar.getnames()):
                    raise ValidationFailed(
                        "Not a VEXORA offline bundle (release.json and images.tar expected)."
                    )
                member = tar.extractfile("release.json")
                signed = json.loads(member.read(MAX_FEED_BYTES)) if member else {}
        except (tarfile.TarError, ValueError) as exc:
            raise ValidationFailed(f"Unreadable bundle: {exc}") from exc
        try:
            manifest = releases.verify(signed)
        except releases.ReleaseError as exc:
            raise ValidationFailed(str(exc)) from exc
        if not releases.newer(manifest.version, vexora.__version__):
            raise Conflict(f"{manifest.version} is not newer than the running version.")
        if releases.newer(manifest.min_upgrade_from, vexora.__version__):
            raise Conflict(f"{manifest.version} needs {manifest.min_upgrade_from} or newer first.")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return signed, manifest


async def accept_bundle(db: AsyncSession, actor: Actor, path: Path) -> dict[str, Any]:
    signed, manifest = await asyncio.to_thread(_read_bundle, path)
    job = _write_job(signed, manifest, actor, "offline", bundle=path.name)
    audit.record(
        db,
        category="configuration",
        action="system.update_requested",
        actor=actor,
        details={
            "version": manifest.version,
            "from": vexora.__version__,
            "source": "offline bundle",
            "job": job["id"],
        },
    )
    await db.commit()
    return job


# --------------------------------------------------------------------------- automatic


def in_window(policy: Any, now: datetime) -> bool:
    start, hours = policy.window_start_hour, policy.window_hours
    return (now.hour - start) % 24 < hours


async def auto_install_if_due(db: AsyncSession) -> dict[str, Any] | None:
    """Worker hook: check every 6 h; install automatically only if the policy allows it."""
    policy = (await settings.load(db)).updates
    row = await db.get(SystemSetting, STATUS_KEY)
    last = (row.value or {}).get("checked_at") if row else None
    if last and datetime.fromisoformat(last) > utcnow() - timedelta(hours=6):
        result = row.value if row else {}
    elif feed_url(policy.channel):
        result = await check(db)
    else:
        return None
    nxt = result.get("next")
    if not nxt or policy.auto_install == "off" or not in_window(policy, utcnow()):
        return None
    if policy.auto_install == "security" and nxt.get("severity") != "security":
        return None
    if not updater_state()["online"] or _active_job():
        return None
    return await request_install(db, Actor.system("auto-update"), nxt["version"])
