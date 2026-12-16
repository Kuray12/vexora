"""Hardening of the update channel and support bundle: signed feed freshness (H29), streamed
feed download (H30), uncompressed bundles only (H31), git auto-install only of verified
commits (H32), scrubbed error texts in the support bundle (H33).

Releases are signed with throwaway keys generated per test.
"""

from __future__ import annotations

import io
import json
import tarfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import delete

import vexora
from vexora.api.context import Actor
from vexora.api.errors import ValidationFailed
from vexora.core.settings import service as settings
from vexora.core.settings.models import SystemSetting
from vexora.core.system import releases, support, updates
from vexora.db.session import get_sessionmaker

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
IMG = {"api": {"ref": "reg/vexora-api:1.1.0", "id": "sha256:" + "a" * 64},
       "web": {"ref": "reg/vexora-web:1.1.0", "id": "sha256:" + "b" * 64}}  # fmt: skip


@pytest.fixture
def key(monkeypatch) -> tuple[str, dict[str, Any]]:  # type: ignore[no-untyped-def]
    pem, pub = releases.keygen()
    monkeypatch.setenv("VEXORA_UPDATE_TRUSTED_KEYS", pub)
    monkeypatch.setattr(vexora, "__version__", "1.0.0")
    return pem, {releases.key_id(pub): releases.trusted_keys()[releases.key_id(pub)]}


def _feed(pem: str, *, fresh: dict[str, Any] | None = None) -> dict[str, Any]:
    signed = releases.sign(
        {"version": "1.1.0", "released_at": "2026-12-01", "summary": "fix",
         "severity": "security", "images": IMG},
        pem,
    )  # fmt: skip
    feed: dict[str, Any] = {"channel": "stable", "releases": [signed]}
    if fresh is not None:
        feed["freshness"] = fresh
    return feed


# --------------------------------------------------------------------------- H29 freshness


def test_unsigned_feed_still_works_with_a_warning(key) -> None:  # type: ignore[no-untyped-def]
    pem, keys = key
    out = releases.plan(_feed(pem), "1.0.0", keys, now=NOW)
    assert out["next"]["version"] == "1.1.0"
    assert out["feed_signed"] is False and "freshness" in out["feed_warning"]


def test_fresh_signed_feed_is_accepted(key) -> None:  # type: ignore[no-untyped-def]
    pem, keys = key
    fresh = releases.sign_feed("stable", pem, 14, now=NOW - timedelta(days=1))
    out = releases.plan(_feed(pem, fresh=fresh), "1.0.0", keys, now=NOW)
    assert out["feed_signed"] is True and out["security_pending"] is True
    assert out["feed_issued_at"] == fresh["statement"]["issued_at"]


def test_expired_feed_is_refused(key) -> None:  # type: ignore[no-untyped-def]
    pem, keys = key
    fresh = releases.sign_feed("stable", pem, 14, now=NOW - timedelta(days=15))
    with pytest.raises(releases.ReleaseError, match="expired"):
        releases.plan(_feed(pem, fresh=fresh), "1.0.0", keys, now=NOW)


def test_feed_from_the_future_wrong_channel_or_tampered_is_refused(key) -> None:  # type: ignore[no-untyped-def]
    pem, keys = key
    future = releases.sign_feed("stable", pem, now=NOW + timedelta(hours=2))
    with pytest.raises(releases.ReleaseError, match="future"):
        releases.plan(_feed(pem, fresh=future), "1.0.0", keys, now=NOW)
    beta = releases.sign_feed("beta", pem, now=NOW)
    with pytest.raises(releases.ReleaseError, match="beta channel"):
        releases.plan(_feed(pem, fresh=beta), "1.0.0", keys, now=NOW)
    tampered = releases.sign_feed("stable", pem, now=NOW - timedelta(days=30))
    tampered["statement"]["expires"] = (NOW + timedelta(days=30)).isoformat()
    with pytest.raises(releases.ReleaseError, match="signature is invalid"):
        releases.plan(_feed(pem, fresh=tampered), "1.0.0", keys, now=NOW)
    other_pem, _ = releases.keygen()
    foreign = releases.sign_feed("stable", other_pem, now=NOW)
    with pytest.raises(releases.ReleaseError, match="unknown key"):
        releases.plan(_feed(pem, fresh=foreign), "1.0.0", keys, now=NOW)


def test_rolled_back_or_stripped_feed_is_refused(key) -> None:  # type: ignore[no-untyped-def]
    pem, keys = key
    seen = (NOW - timedelta(days=1)).isoformat(timespec="seconds")
    older = releases.sign_feed("stable", pem, now=NOW - timedelta(days=3))
    with pytest.raises(releases.ReleaseError, match="older"):
        releases.plan(_feed(pem, fresh=older), "1.0.0", keys, now=NOW, seen_issued_at=seen)
    with pytest.raises(releases.ReleaseError, match="no longer"):
        releases.plan(_feed(pem), "1.0.0", keys, now=NOW, seen_issued_at=seen)
    newer = releases.sign_feed("stable", pem, now=NOW)
    assert releases.plan(_feed(pem, fresh=newer), "1.0.0", keys, now=NOW, seen_issued_at=seen)


async def test_check_keeps_the_newest_feed_date_after_a_refused_feed(key, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pem, _ = key
    monkeypatch.setenv("VEXORA_UPDATE_FEED_URL", "https://updates.example/vexora")
    fresh = releases.sign_feed("stable", pem)
    stale = releases.sign_feed("stable", pem, now=datetime.now(UTC) - timedelta(days=2))

    async def serve(feed: dict[str, Any]) -> Any:
        async def fetch(url: str) -> dict[str, Any]:
            return feed

        return fetch

    try:
        async with get_sessionmaker()() as db:
            ok = await updates.check(db, await serve(_feed(pem, fresh=fresh)))
            assert ok["feed_signed"] is True and "error" not in ok
            bad = await updates.check(db, await serve(_feed(pem, fresh=stale)))
            assert "older" in bad["error"]
            assert bad["feed_issued_at"] == fresh["statement"]["issued_at"]
            still = await updates.check(db, await serve(_feed(pem)))  # stripped statement
            assert "no longer" in still["error"]
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(SystemSetting).where(SystemSetting.key == updates.STATUS_KEY))
            await db.commit()


# --------------------------------------------------------------------------- H30 streamed feed


async def test_fetch_feed_stops_reading_at_the_cap(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    sent = {"chunks": 0}

    async def endless() -> AsyncIterator[bytes]:
        while True:
            sent["chunks"] += 1
            yield b" " * 65536

    real = httpx.AsyncClient

    def client(*a: Any, **kw: Any) -> httpx.AsyncClient:
        kw["transport"] = httpx.MockTransport(lambda r: httpx.Response(200, content=endless()))
        return real(*a, **kw)

    monkeypatch.setattr(updates.httpx, "AsyncClient", client)
    with pytest.raises(releases.ReleaseError, match="too large"):
        await updates.fetch_feed("https://updates.example/vexora/stable.json")
    assert sent["chunks"] <= updates.MAX_FEED_BYTES // 65536 + 2


async def test_fetch_feed_parses_a_small_feed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    real = httpx.AsyncClient

    def client(*a: Any, **kw: Any) -> httpx.AsyncClient:
        kw["transport"] = httpx.MockTransport(
            lambda r: httpx.Response(200, json={"channel": "stable", "releases": []})
        )
        return real(*a, **kw)

    monkeypatch.setattr(updates.httpx, "AsyncClient", client)
    assert (await updates.fetch_feed("https://updates.example/x.json"))["channel"] == "stable"


# --------------------------------------------------------------------------- H31 bundles


def test_compressed_bundle_is_refused_and_deleted(key, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    pem, _ = key
    path = tmp_path / "b.tar"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("release.json", json.dumps(_feed(pem)["releases"][0]).encode()),
                           ("images.tar", b"tar")):  # fmt: skip
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ValidationFailed, match="Unreadable bundle"):
        updates._read_bundle(path)
    assert not path.exists()


# --------------------------------------------------------------------------- H32 git auto-install


async def test_git_auto_install_needs_verified_signatures(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    state: dict[str, Any] = {
        "remote_head": {"sha": "a" * 40},
        "behind": 2,
        "ahead": 0,
        "dirty": [],
        "signatures": "not_configured",
    }
    requested: list[str] = []

    async def install(db: Any, actor: Any, sha: str) -> dict[str, Any]:
        requested.append(sha)
        return {"id": "j"}

    monkeypatch.setattr(updates, "git_mode", lambda: True)
    monkeypatch.setattr(updates, "git_state", lambda: state)
    monkeypatch.setattr(updates, "updater_state", lambda: {"online": True})
    monkeypatch.setattr(updates, "in_window", lambda p, n: True)
    monkeypatch.setattr(updates, "_active_job", lambda: None)
    monkeypatch.setattr(updates, "request_git_install", install)
    actor = Actor.system("test")
    async with get_sessionmaker()() as db:
        before = (await settings.load(db)).updates.auto_install
        await settings.update(
            db, actor, settings.SettingsPatch(updates=settings.UpdatesPatch(auto_install="all"))
        )
        try:
            for sig in ("not_configured", "unverified", None):
                state["signatures"] = sig
                assert await updates.auto_install_if_due(db) is None
            assert requested == []
            state["signatures"] = "verified"
            assert await updates.auto_install_if_due(db) == {"id": "j"}
            assert requested == ["a" * 40]
        finally:
            await settings.update(
                db,
                actor,
                settings.SettingsPatch(updates=settings.UpdatesPatch(auto_install=before)),
            )


# --------------------------------------------------------------------------- H33 support bundle


def test_support_bundle_scrubs_free_text_errors() -> None:
    raw = (
        "connection failed: HTTP 401 from https://siem.corp.example:9200/_search?session=Zx9 "
        '{"error":"invalid key","detail":"abc"} for admin@corp.example; '
        "session 9f8e7d6c5b4a39281706f5e4d3c2b1a0aa expired; X-Auth eyJhbGciOiJIUzI1NiJ9.e30.ZRrH"
    )
    out = support.scrub_error(raw)
    assert out is not None
    for leaked in ("_search", "session=Zx9", "invalid key", "admin@corp.example",
                   "9f8e7d6c5b4a39281706f5e4d3c2b1a0aa", "eyJhbGciOiJIUzI1NiJ9"):  # fmt: skip
        assert leaked not in out
    assert "HTTP 401" in out and "siem.corp.example:9200" in out
    assert support.scrub_error("connection failed: [Errno 111] Connection refused") == (
        "connection failed: [Errno 111] Connection refused"
    )
    assert support.scrub_error(None) is None
    assert len(support.scrub_error("x " * 1000) or "") <= support.ERROR_MAX + 3
