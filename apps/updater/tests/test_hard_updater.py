"""Updater hardening: the running version is never assumed (H28), offline bundles are removed
after the job and must be uncompressed (H31), git updates can require SSH-signed commits
(H32). Scripted Docker; git tests use local repositories only (no network)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import updater as up
from test_fix_platform_updater import API_ID, API_REF, WEB_ID, WEB_REF, Docker, offline_job, sign
from test_fix_platform_updater import env as env
from test_updater_git import Docker as GitDocker
from test_updater_git import commit, gjob, sh
from test_updater_git import repos as repos


class Reports(Docker):
    """Scripted docker whose running API reports ``version`` (compose exec ... vexora)."""

    def __init__(self, version: str, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.version = version

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        if "exec -T api python" in " ".join(cmd):
            self.cmds.append(" ".join(cmd))
            return (0, f"{self.version}\n") if self.version else (1, "service not running")
        return super().__call__(cmd)


def _online(key: Any) -> dict[str, Any]:
    return {"id": "j1", "version": "1.1.0", "source": "online", "release": sign(key)}


# --------------------------------------------------------------------------- H28


def test_unknown_running_version_is_refused(env) -> None:  # type: ignore[no-untyped-def]
    key, project = env
    (project / ".env").write_text("VEXORA_SECRET_KEY=x\n")  # no VEXORA_VERSION
    d = Reports("", {API_REF: API_ID, WEB_REF: WEB_ID})
    res = up.Job(_online(key), d).apply()
    assert res["state"] == "failed" and "running version is unknown" in res["error"]
    assert not any("pull" in c or "pg_dump" in c for c in d.cmds)


def test_running_image_newer_than_env_blocks_a_downgrade(env) -> None:  # type: ignore[no-untyped-def]
    key, _ = env  # .env says 1.0.0, the running API reports 1.2.0
    d = Reports("1.2.0", {API_REF: API_ID, WEB_REF: WEB_ID})
    res = up.Job(_online(key), d).apply()
    assert res["state"] == "failed" and "not newer than 1.2.0" in res["error"]


def test_job_from_version_counts_too(env) -> None:  # type: ignore[no-untyped-def]
    key, project = env
    (project / ".env").write_text("VEXORA_SECRET_KEY=x\n")
    job = _online(key) | {"from_version": "1.1.0-dev"}
    res = up.Job(job, Reports("", {API_REF: API_ID, WEB_REF: WEB_ID})).apply()
    assert res["state"] == "failed" and "not newer than 1.1.0" in res["error"]


def test_known_older_version_still_updates(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    d = Reports("1.0.0", {API_REF: API_ID, WEB_REF: WEB_ID}, f"Loaded image: {API_REF}\n")
    res = up.Job(offline_job(key, tmp_path), d).apply()
    assert res["state"] == "succeeded", res
    assert "from 1.0.0" in res["steps"][0]["detail"]


# --------------------------------------------------------------------------- H31


def test_bundle_and_extracted_images_are_deleted_after_success(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    d = Reports("1.0.0", {API_REF: API_ID, WEB_REF: WEB_ID}, f"Loaded image: {API_REF}\n")
    job = offline_job(key, tmp_path)
    bundles = up.UPDATES / "bundles"
    assert (bundles / "b.tar").exists()
    res = up.Job(job, d).apply()
    assert res["state"] == "succeeded", res
    assert not (bundles / "b.tar").exists() and not (bundles / "b-images.tar").exists()


def test_bundle_is_deleted_after_failure(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    d = Reports("1.0.0", {API_REF: "sha256:" + "e" * 64, WEB_REF: WEB_ID})  # wrong image
    job = offline_job(key, tmp_path)
    res = up.Job(job, d).apply()
    assert res["state"] == "failed"
    bundles = up.UPDATES / "bundles"
    assert not (bundles / "b.tar").exists() and not (bundles / "b-images.tar").exists()


def test_compressed_bundle_is_refused(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    job = offline_job(key, tmp_path)
    bundles = up.UPDATES / "bundles"
    plain = bundles / "b.tar"
    with tarfile.open(plain) as src, tarfile.open(bundles / "gz.tar", "w:gz") as dst:
        for m in src.getmembers():
            dst.addfile(m, src.extractfile(m))
    d = Reports("1.0.0", {API_REF: API_ID, WEB_REF: WEB_ID})
    res = up.Job(job | {"bundle": "gz.tar"}, d).apply()
    assert res["state"] == "failed" and not any(c.startswith("docker load") for c in d.cmds)
    assert not (bundles / "gz.tar").exists()


def test_bundle_name_cannot_leave_the_bundles_directory(env, tmp_path) -> None:  # type: ignore[no-untyped-def]
    key, _ = env
    victim = up.UPDATES / "keep.tar"
    job = offline_job(key, tmp_path)
    victim.write_bytes(b"x")
    d = Reports("1.0.0", {API_REF: API_ID, WEB_REF: WEB_ID})
    up.Job(job | {"bundle": "../keep.tar"}, d).apply()
    assert victim.exists()


# --------------------------------------------------------------------------- H32


def test_signatures_not_configured_by_default(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(up, "GIT_ALLOWED_SIGNERS", "")
    assert up.verify_signatures("a" * 40, "b" * 40) == "not_configured"


def test_missing_allowed_signers_file_fails_closed(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(up, "GIT_ALLOWED_SIGNERS", str(tmp_path / "missing"))
    with pytest.raises(up.UpdateFailed, match="not found"):
        up.verify_signatures("a" * 40, "b" * 40)


def _ssh_key(tmp: Path) -> Path | None:
    if shutil.which("ssh-keygen") is None:
        return None
    key = tmp / "signer"
    p = subprocess.run(  # noqa: S603
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "signer", "-f", str(key)],  # noqa: S607
        capture_output=True,
        check=False,
    )
    return key if p.returncode == 0 else None


def _signed_commit(dev: Path, key: Path, version: str) -> str:
    (dev / "VERSION").write_text(version + "\n")
    sh(dev, "add", "-A")
    sh(dev, "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}.pub",
       "commit", "-q", "-S", "-m", f"signed {version}")  # fmt: skip
    return sh(dev, "rev-parse", "HEAD")


def test_git_update_requires_signed_commits(repos, monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    dev, project, _ = repos
    key = _ssh_key(tmp_path)
    if key is None:
        pytest.skip("ssh-keygen not available")
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"t@example.invalid {key.with_suffix('.pub').read_text().strip()}\n")
    monkeypatch.setattr(up, "GIT_ALLOWED_SIGNERS", str(signers))
    try:
        good = _signed_commit(dev, key, "1.1.0")
    except subprocess.CalledProcessError:
        pytest.skip("git cannot sign with ssh here")
    sh(dev, "push", "-q", "origin", "main")
    st = up.git_check()
    assert st["signatures"] == "verified", st
    # an unsigned commit on top: check reports it, the install refuses it
    bad = commit(dev, "1.2.0", "unsigned")
    sh(dev, "push", "-q", "origin", "main")
    st = up.git_check()
    assert st["signatures"] == "unverified" and bad[:10] in st["signature_error"]
    d = GitDocker()
    res = up.GitJob(gjob(bad), d).apply()
    assert res["state"] == "failed" and "not signed by an allowed signer" in res["error"]
    assert sh(project, "rev-parse", "HEAD") != bad
    assert not any("build" in c for c in d.cmds)
    assert good
