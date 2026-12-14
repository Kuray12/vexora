"""Maintenance: signed releases, update feed, install requests, offline bundles, support bundle."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

import vexora
from tests.conftest import login, make_user
from vexora.core.settings.models import SystemSetting
from vexora.core.system import releases, support, updates
from vexora.db.session import get_sessionmaker

IMG = {
    "api": {"ref": "reg/vexora-api:{v}", "id": "sha256:" + "a" * 64},
    "web": {"ref": "reg/vexora-web:{v}", "id": "sha256:" + "b" * 64},
}


def manifest(version: str, **kw: Any) -> dict[str, Any]:
    return {
        "version": version,
        "released_at": "2026-11-20",
        "summary": f"VEXORA {version}",
        "severity": kw.get("severity", "bugfix"),
        "min_upgrade_from": kw.get("min", "0.0.0"),
        "images": {k: {"ref": v["ref"].format(v=version), "id": v["id"]} for k, v in IMG.items()},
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


def test_signature_binds_every_field(key) -> None:  # type: ignore[no-untyped-def]
    signed = releases.sign(manifest("1.1.0"), key)
    assert releases.verify(signed).version == "1.1.0"
    tampered = json.loads(json.dumps(signed))
    tampered["manifest"]["images"]["api"]["ref"] = "attacker/api:1"
    with pytest.raises(releases.ReleaseError, match="invalid"):
        releases.verify(tampered)
    other_pem, _ = releases.keygen()
    with pytest.raises(releases.ReleaseError, match="unknown key"):
        releases.verify(releases.sign(manifest("1.1.0"), other_pem))


def test_versions_and_upgrade_path(key) -> None:  # type: ignore[no-untyped-def]
    assert releases.newer("1.10.0", "1.9.3") and releases.newer("1.0.0", "1.0.0-rc.2")
    assert not releases.newer("1.0.0", "1.0.0-dev")
    feed = {
        "releases": [
            releases.sign(manifest("2.0.0", min="1.5.0"), key),
            releases.sign(manifest("1.6.0", severity="security"), key),
            releases.sign(manifest("0.9.0"), key),
            {"manifest": manifest("9.9.9"), "signature": "x", "key_id": "nope"},
        ]
    }
    p = releases.plan(feed, "1.0.0")
    assert p["latest"]["version"] == "2.0.0" and p["next"]["version"] == "1.6.0"
    assert "needs 1.5.0" in p["path_note"] and p["security_pending"]
    assert p["rejected"]  # the unsigned 9.9.9 is never offered


async def test_check_install_and_job_files(app, key, updates_dir) -> None:  # type: ignore[no-untyped-def]
    feed = {"releases": [releases.sign(manifest("1.1.0"), key)]}

    async def fake_fetch(url: str) -> dict[str, Any]:
        assert url == "https://updates.example/vexora/stable.json"
        return feed

    async with get_sessionmaker()() as db:
        res = await updates.check(db, fetch=fake_fetch)
    assert res["next"]["version"] == "1.1.0"
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(adm, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        st = (await adm.get("/api/v1/system/updates")).json()
        assert st["updater"]["online"] and st["last_check"]["next"]["version"] == "1.1.0"
        assert (
            await l2.post("/api/v1/system/updates/install", json={"version": "1.1.0"})
        ).status_code == 403
        assert (
            await adm.post("/api/v1/system/updates/install", json={"version": "9.9.9"})
        ).status_code == 422
        r = await adm.post("/api/v1/system/updates/install", json={"version": "1.1.0"})
        assert r.status_code == 202, r.text
        job = json.loads((updates_dir / "jobs" / f"{r.json()['id']}.json").read_text())
        assert releases.verify(job["release"]).version == "1.1.0"  # updater gets the signed blob
        again = await adm.post("/api/v1/system/updates/install", json={"version": "1.1.0"})
        assert again.status_code == 409  # one update at a time
        listed = (await adm.get("/api/v1/system/updates")).json()["jobs"]
        assert listed[0]["status"]["state"] == "queued" and "release" not in listed[0]
        assert (await l2.get("/api/v1/system/version")).json()["version"] == "1.0.0"
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == updates.STATUS_KEY))
        await db.commit()


def _bundle(path: Path, signed: dict[str, Any] | None) -> Path:
    with tarfile.open(path, "w") as tar:
        if signed is not None:
            data = json.dumps(signed).encode()
            info = tarfile.TarInfo("release.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("images.tar")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"tar"))
    return path


async def test_offline_bundle(app, key, updates_dir) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("administrator"))
        good = _bundle(updates_dir / "good.tar", releases.sign(manifest("1.2.0"), key))
        bad = _bundle(
            updates_dir / "bad.tar",
            {"manifest": manifest("1.2.0"), "signature": "AA", "key_id": "x"},
        )
        r = await c.post(
            "/api/v1/system/updates/bundle",
            files={"file": ("bad.tar", bad.read_bytes(), "application/x-tar")},
        )
        assert r.status_code == 422 and "unknown key" in r.text
        assert not any((updates_dir / "bundles").glob("*.tar"))  # rejected upload removed
        r = await c.post(
            "/api/v1/system/updates/bundle",
            files={"file": ("good.tar", good.read_bytes(), "application/x-tar")},
        )
        assert r.status_code == 202 and r.json()["source"] == "offline", r.text
        assert len(list((updates_dir / "bundles").glob("*.tar"))) == 1


async def test_auto_install_follows_the_policy(key, updates_dir, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from tests.conftest import SYSTEM
    from vexora.core.settings import service as settings

    real_in_window = updates.in_window
    feed = {"releases": [releases.sign(manifest("1.3.0", severity="feature"), key)]}

    async def fake_fetch(url: str) -> dict[str, Any]:
        return feed

    async with get_sessionmaker()() as db:
        await updates.check(db, fetch=fake_fetch)
        await settings.update(
            db,
            SYSTEM,
            settings.SettingsPatch(
                updates=settings.UpdatesPatch(
                    auto_install="security", window_start_hour=0, window_hours=12
                )
            ),
        )
        monkeypatch.setattr(updates, "in_window", lambda p, n: True)
        assert await updates.auto_install_if_due(db) is None  # feature release: notify only
        feed["releases"] = [releases.sign(manifest("1.3.1", severity="security"), key)]
        await updates.check(db, fetch=fake_fetch)
        job = await updates.auto_install_if_due(db)
        assert job and job["version"] == "1.3.1" and job["requested_by"] == "auto-update"
        await settings.update(
            db, SYSTEM, settings.SettingsPatch(updates=settings.UpdatesPatch(auto_install="off"))
        )
        await db.execute(delete(SystemSetting).where(SystemSetting.key == updates.STATUS_KEY))
        await db.commit()
    p = settings.UpdateSettings(window_start_hour=22, window_hours=4)
    at = datetime(2026, 1, 1, 23, tzinfo=UTC)
    assert real_in_window(p, at) and real_in_window(p, at + timedelta(hours=2))
    assert not real_in_window(p, at + timedelta(hours=4))


async def test_support_bundle_is_redacted(app) -> None:  # type: ignore[no-untyped-def]
    assert support.redact('password="hunter2" url=postgres://u:pw@db/x token: abc') == (
        'password="***" url=postgres://***:***@db/x token: ***'
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("administrator"))
        r = await c.get("/api/v1/system/support-bundle")
        assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        body = zipfile.ZipFile(io.BytesIO(r.content)).read("vexora-support.json").decode()
        data = json.loads(body)
        assert data["platform"]["version"] and "audit_chain" in data
        import os

        assert os.environ["VEXORA_SECRET_KEY"] not in body
