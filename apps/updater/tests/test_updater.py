"""Updater state machine against a scripted Docker (no real containers touched)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import updater as up

API_OLD, API_NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64
WEB_NEW = "sha256:" + "c" * 64


def keypair() -> tuple[Ed25519PrivateKey, str]:
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, base64.b64encode(pub).decode()


def signed(key: Ed25519PrivateKey, pub: str, version: str = "1.1.0", **kw: Any) -> dict[str, Any]:
    import hashlib

    m = {
        "schema_version": 1,
        "product": "vexora",
        "version": version,
        "channel": "stable",
        "released_at": "2026-11-20",
        "min_upgrade_from": kw.get("min", "1.0.0"),
        "severity": "bugfix",
        "summary": "fixes",
        "notes": "",
        "images": {
            "api": {"ref": "reg/vexora-api:" + version, "id": API_NEW},
            "web": {"ref": "reg/vexora-web:" + version, "id": WEB_NEW},
        },
    }
    body = json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {
        "manifest": m,
        "signature": base64.b64encode(key.sign(body)).decode(),
        "key_id": hashlib.sha256(base64.b64decode(pub)).hexdigest()[:16],
    }


class Docker:
    """Scripted docker CLI: records commands and answers like the real one."""

    def __init__(
        self,
        *,
        pulled: bool = True,
        new_healthy: bool = True,
        old_healthy: bool = True,
        migrate_ok: bool = True,
    ) -> None:
        self.cmds: list[str] = []
        self.pulled = {"api", "web"} if pulled else set()
        self.new_healthy, self.old_healthy = new_healthy, old_healthy
        self.migrate_ok = migrate_ok
        self.running = API_OLD
        self.switched = False

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        c = " ".join(cmd)
        self.cmds.append(c)
        if "image inspect" in c:
            name = "api" if "vexora-api" in c else "web"
            if name not in self.pulled:
                return 1, "no such image"
            return 0, API_NEW if name == "api" else WEB_NEW
        if c.startswith("docker pull"):
            self.pulled.add("api" if "vexora-api" in c else "web")
            return 0, "pulled"
        if "pg_dump" in c:
            return 0, ""
        if "run --rm --no-deps migrate" in c:
            return (0, "upgraded") if self.migrate_ok else (1, "alembic error")
        if "up -d --no-deps --no-build api worker web" in c:
            env = (up.PROJECT / ".env").read_text()
            self.running = API_NEW if "VEXORA_VERSION=1.1.0" in env else API_OLD
            self.switched = True
            return 0, "recreated"
        if "ps -q api" in c:
            return 0, "cid123\n"
        if c.startswith("docker inspect"):
            healthy = (
                self.new_healthy
                if self.running == API_NEW
                else self.old_healthy or not self.switched
            )
            return 0, f"{self.running} {'healthy' if healthy else 'unhealthy'}"
        if "pg_restore" in c:
            return 0, "restored"
        return 0, ""


@pytest.fixture
def env(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    key, pub = keypair()
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "test.pub").write_text(pub)
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("VEXORA_SECRET_KEY=x\nVEXORA_VERSION=1.0.0\n")
    monkeypatch.setattr(up, "UPDATES", tmp_path / "updates")
    monkeypatch.setattr(up, "PROJECT", project)
    monkeypatch.setattr(up, "KEYS_DIR", keys)
    monkeypatch.setattr(up, "HEALTH_TIMEOUT", 1)
    monkeypatch.setattr(up.time, "sleep", lambda s: None)
    return key, pub, project


def job(release: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "j1",
        "version": release["manifest"]["version"],
        "source": "online",
        "release": release,
    }


def test_success_switches_and_records_every_step(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    d = Docker(pulled=False)
    res = up.Job(job(signed(key, pub)), d).apply()
    assert res["state"] == "succeeded", res
    assert [s["step"] for s in res["steps"]] == [
        "verify",
        "preflight",
        "pull api",
        "pull web",
        "images",
        "backup",
        "migrate",
        "switch",
        "health",
    ]
    text = (project / ".env").read_text()
    assert "VEXORA_VERSION=1.1.0" in text and "VEXORA_API_IMAGE=reg/vexora-api:1.1.0" in text
    assert "VEXORA_SECRET_KEY=x" in text  # other settings untouched
    order = [c for c in d.cmds if "migrate" in c or "--no-build api" in c]
    assert "migrate" in order[0]  # migrations before the switch


def test_untrusted_or_tampered_release_is_refused(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    rel = signed(key, pub)
    rel["manifest"]["images"]["api"]["ref"] = "evil/image:1"
    d = Docker()
    res = up.Job(job(rel), d).apply()
    assert res["state"] == "failed" and "signature" in res["error"]
    assert d.cmds == [] and "1.0.0" in (project / ".env").read_text()
    other, other_pub = keypair()
    res = up.Job(job(signed(other, other_pub)), Docker()).apply()
    assert "trusted key" in res["error"]


def test_upgrade_path_and_version_checks(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, _ = env
    assert "not newer" in up.Job(job(signed(key, pub, "1.0.0")), Docker()).apply()["error"]
    res = up.Job(job(signed(key, pub, "2.0.0", min="1.5.0")), Docker()).apply()
    assert "needs 1.5.0" in res["error"]


def test_image_not_matching_the_signature_stops_before_backup(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, _ = env
    d = Docker()
    # a validly signed release whose web image ID differs from what the registry serves
    rel_bad = signed(key, pub)
    rel_bad["manifest"]["images"]["web"]["id"] = "sha256:" + "d" * 64
    body = json.dumps(rel_bad["manifest"], sort_keys=True, separators=(",", ":")).encode()
    rel_bad["signature"] = base64.b64encode(key.sign(body)).decode()
    res = up.Job(job(rel_bad), d).apply()
    assert res["state"] == "failed" and "does not match" in res["error"]
    assert not any("pg_dump" in c or "migrate" in c for c in d.cmds)


def test_failed_migration_keeps_the_running_version(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    d = Docker(migrate_ok=False)
    res = up.Job(job(signed(key, pub)), d).apply()
    assert res["state"] == "failed"
    assert not any("--no-build api" in c for c in d.cmds)  # never switched
    assert "VEXORA_VERSION=1.0.0" in (project / ".env").read_text()


def test_unhealthy_new_version_rolls_back(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    d = Docker(new_healthy=False)
    res = up.Job(job(signed(key, pub)), d).apply()
    steps = [s["step"] for s in res["steps"]]
    assert res["state"] == "failed" and "rollback" in steps and "rollback health" in steps
    assert "restore database" not in steps
    assert "VEXORA_VERSION=1.0.0" in (project / ".env").read_text()
    assert d.running == API_OLD


def test_restores_backup_when_previous_version_is_unhealthy_too(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, _ = env
    d = Docker(new_healthy=False, old_healthy=False)
    res = up.Job(job(signed(key, pub)), d).apply()
    steps = [s["step"] for s in res["steps"]]
    assert "restore database" in steps and any("pg_restore" in c for c in d.cmds)


def test_set_env_preserves_comments_and_order() -> None:
    lines = ["# header", "A=1", "VEXORA_VERSION=1.0.0", "B=2"]
    out = up.set_env(lines, {"VEXORA_VERSION": "1.1.0", "VEXORA_API_IMAGE": "r/a:1"})
    assert out == ["# header", "A=1", "VEXORA_VERSION=1.1.0", "B=2", "VEXORA_API_IMAGE=r/a:1"]


def test_preflight_refuses_low_disk_and_unhealthy_current(env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    from collections import namedtuple

    du = namedtuple("du", "total used free")
    monkeypatch.setattr(up.shutil, "disk_usage", lambda p: du(100, 99, 1 * 1024**3))
    d = Docker()
    res = up.Job(job(signed(key, pub)), d).apply()
    assert res["state"] == "failed" and "GB free" in res["error"]
    assert not any("pull" in c or "pg_dump" in c for c in d.cmds)
    monkeypatch.setattr(up.shutil, "disk_usage", lambda p: du(100, 1, 50 * 1024**3))
    d = Docker(old_healthy=False)
    d.switched = True  # the running version is already broken
    res = up.Job(job(signed(key, pub)), d).apply()
    assert (
        "not healthy" in res["error"] and "VEXORA_VERSION=1.0.0" in (project / ".env").read_text()
    )


MAN_API, MAN_WEB = "sha256:" + "d" * 64, "sha256:" + "e" * 64


class ContainerdDocker(Docker):
    """Docker with the containerd image store: the image ID is the manifest/index digest."""

    def __init__(self, *, moved_tag: bool = False, **kw: Any) -> None:
        super().__init__(**kw)
        self.moved_tag = moved_tag

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        c = " ".join(cmd)
        if "image inspect" in c:
            self.cmds.append(c)
            name = "api" if "vexora-api" in c else "web"
            if name not in self.pulled:
                return 1, "no such image"
            man = MAN_API if name == "api" else MAN_WEB
            if "RepoDigests" in c:
                return 0, json.dumps([f"reg/vexora-{name}@{man}"])
            return 0, man
        if "imagetools inspect --raw" in c:
            self.cmds.append(c)
            if c.endswith(MAN_API):  # an index: platform manifest + build attestation
                return 0, json.dumps(
                    {
                        "manifests": [
                            {"digest": "sha256:" + "1" * 64, "platform": {"os": "linux"}},
                            {"digest": "sha256:" + "2" * 64, "platform": {"os": "unknown"}},
                        ]
                    }
                )
            if c.endswith("1" * 64):
                cfg = "sha256:" + "f" * 64 if self.moved_tag else API_NEW
                return 0, json.dumps({"config": {"digest": cfg}})
            if c.endswith(MAN_WEB):
                return 0, json.dumps({"config": {"digest": WEB_NEW}})
            return 1, "not found"
        rc, out = super().__call__(cmd)
        if "up -d --no-deps --no-build api worker web" in c and self.running == API_NEW:
            self.running = MAN_API
        if c.startswith("docker inspect") and self.running == MAN_API:
            out = out.replace(API_NEW, MAN_API)
        return rc, out


def test_containerd_image_store_matches_signed_config_digest(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    d = ContainerdDocker(pulled=False)
    d.running = API_OLD
    res = up.Job(job(signed(key, pub)), d).apply()
    assert res["state"] == "succeeded", res
    assert any("imagetools inspect --raw reg/vexora-api@" + MAN_API in c for c in d.cmds)
    assert "VEXORA_VERSION=1.1.0" in (project / ".env").read_text()


def test_containerd_moved_tag_is_refused(env) -> None:  # type: ignore[no-untyped-def]
    key, pub, project = env
    d = ContainerdDocker(pulled=False, moved_tag=True)
    res = up.Job(job(signed(key, pub)), d).apply()
    assert res["state"] == "failed" and "does not match the signed release" in res["error"]
    assert not any("pg_dump" in c for c in d.cmds)
    assert "VEXORA_VERSION=1.0.0" in (project / ".env").read_text()


def test_bundle_configs_hashes_the_config_blob(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import hashlib
    import io
    import tarfile

    cfg = b'{"architecture":"amd64"}'
    hexd = hashlib.sha256(cfg).hexdigest()
    manifest = json.dumps(
        [{"Config": f"blobs/sha256/{hexd}", "RepoTags": ["reg/vexora-api:1.1.0"], "Layers": []}]
    ).encode()
    path = tmp_path / "images.tar"
    with tarfile.open(path, "w") as tar:
        for name, data in ((f"blobs/sha256/{hexd}", cfg), ("manifest.json", manifest)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    signed = {"reg/vexora-api:1.1.0": "sha256:" + hexd}
    assert up.verify_bundle(path, signed) == {"reg/vexora-api:1.1.0": {"sha256:" + hexd}}
