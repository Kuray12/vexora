"""F17: the signed manifest channel must match the installation's update channel."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import delete

import vexora
from tests.conftest import SYSTEM
from vexora.api.context import Actor
from vexora.api.errors import Conflict
from vexora.core.settings import service as settings
from vexora.core.settings.models import SystemSetting
from vexora.core.system import releases, updates
from vexora.db.session import get_sessionmaker


def manifest(version: str, channel: str = "stable", severity: str = "bugfix") -> dict[str, Any]:
    return {
        "version": version,
        "channel": channel,
        "released_at": "2026-12-01",
        "summary": f"VEXORA {version}",
        "severity": severity,
        "images": {
            "api": {"ref": f"reg/vexora-api:{version}", "id": "sha256:" + "a" * 64},
            "web": {"ref": f"reg/vexora-web:{version}", "id": "sha256:" + "b" * 64},
        },
    }


@pytest.fixture
def key(monkeypatch) -> str:  # type: ignore[no-untyped-def]
    pem, pub = releases.keygen()
    monkeypatch.setenv("VEXORA_UPDATE_TRUSTED_KEYS", pub)
    monkeypatch.setattr(vexora, "__version__", "1.0.0")
    return pem


@pytest.fixture
def updates_dir(tmp_path, monkeypatch) -> Path:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("VEXORA_UPDATES_DIR", str(tmp_path))
    monkeypatch.setenv("VEXORA_UPDATE_FEED_URL", "https://updates.example/vexora")
    (tmp_path / "updater.json").write_text(
        json.dumps({"version": "1.0.0", "at": datetime.now(UTC).isoformat()})
    )
    return tmp_path


async def _set_channel(db, channel: str, **kw: Any) -> None:  # type: ignore[no-untyped-def]
    await settings.update(
        db, SYSTEM, settings.SettingsPatch(updates=settings.UpdatesPatch(channel=channel, **kw))
    )


async def _cleanup(db) -> None:  # type: ignore[no-untyped-def]
    await _set_channel(db, "stable", auto_install="off")
    await db.execute(delete(SystemSetting).where(SystemSetting.key == updates.STATUS_KEY))
    await db.commit()


def test_plan_rejects_a_beta_release_on_the_stable_channel(key) -> None:  # type: ignore[no-untyped-def]
    feed = {
        "releases": [
            releases.sign(manifest("1.2.0", "beta", "security"), key),
            releases.sign(manifest("1.1.0", "stable"), key),
        ]
    }
    stable = releases.plan(feed, "1.0.0", channel="stable")
    assert stable["latest"]["version"] == "1.1.0" and stable["next"]["version"] == "1.1.0"
    assert not stable["security_pending"]  # the beta security release is not counted
    assert any("beta channel" in r for r in stable["rejected"])
    beta = releases.plan(feed, "1.0.0", channel="beta")
    assert beta["next"]["version"] == "1.2.0" and not beta["rejected"]
    # the default is the strict (stable) policy
    assert releases.plan(feed, "1.0.0")["next"]["version"] == "1.1.0"
    with pytest.raises(releases.ReleaseError):
        releases.check_channel(releases.verify(feed["releases"][0]), "nightly")


async def test_check_and_install_refuse_a_beta_release_on_stable(key, updates_dir) -> None:  # type: ignore[no-untyped-def]
    beta = releases.sign(manifest("1.2.0", "beta"), key)

    async def fake_fetch(url: str) -> dict[str, Any]:
        assert url.endswith("/stable.json")
        return {"channel": "stable", "releases": [beta]}

    async with get_sessionmaker()() as db:
        try:
            await _set_channel(db, "stable")
            res = await updates.check(db, fetch=fake_fetch)
            assert res["next"] is None and res["rejected"]
            # stored status forged / left over from a beta check: install still refuses
            row = await db.get(SystemSetting, updates.STATUS_KEY)
            row.value = {**row.value, "next": beta["manifest"], "next_signed": beta}
            await db.commit()
            with pytest.raises(Conflict) as err:
                await updates.request_install(db, Actor.system("test"), "1.2.0")
            assert err.value.code == "wrong_channel"
            assert not list((updates_dir / "jobs").glob("*.json"))
            # auto-install never picks it up either
            await _set_channel(db, "stable", auto_install="all", window_start_hour=0)
            row = await db.get(SystemSetting, updates.STATUS_KEY)
            row.value = {**row.value, "checked_at": datetime.now(UTC).isoformat()}
            await db.commit()
            updates_in_window = updates.in_window
            updates.in_window = lambda p, n: True  # type: ignore[assignment]
            try:
                assert await updates.auto_install_if_due(db) is None
            finally:
                updates.in_window = updates_in_window  # type: ignore[assignment]
            # on the beta channel the same release is installable; the job carries the channel
            await _set_channel(db, "beta", auto_install="off")
            job = await updates.request_install(db, Actor.system("test"), "1.2.0")
            stored = json.loads((updates_dir / "jobs" / f"{job['id']}.json").read_text())
            assert stored["channel"] == "beta" and job["channel"] == "beta"
        finally:
            await _cleanup(db)


def _bundle(path: Path, signed: dict[str, Any]) -> Path:
    with tarfile.open(path, "w") as tar:
        for name, data in (("release.json", json.dumps(signed).encode()), ("images.tar", b"x")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


async def test_offline_bundle_for_another_channel_is_refused(key, updates_dir) -> None:  # type: ignore[no-untyped-def]
    (updates_dir / "bundles").mkdir()
    path = _bundle(updates_dir / "bundles" / "b.tar", releases.sign(manifest("1.2.0", "beta"), key))
    async with get_sessionmaker()() as db:
        try:
            await _set_channel(db, "stable")
            with pytest.raises(Conflict) as err:
                await updates.accept_bundle(db, Actor.system("test"), path)
            assert err.value.code == "wrong_channel"
            assert not path.exists() and not list((updates_dir / "jobs").glob("*.json"))
            ok = _bundle(updates_dir / "bundles" / "s.tar", releases.sign(manifest("1.2.0"), key))
            job = await updates.accept_bundle(db, Actor.system("test"), ok)
            assert job["channel"] == "stable" and job["source"] == "offline"
        finally:
            await _cleanup(db)
