"""Git mode against real git repositories (a local bare "origin") and a scripted Docker."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import updater as up

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

OLD, NEW = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def sh(cwd: Path, *args: str) -> str:
    p = subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],  # noqa: S607
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return p.stdout.strip()


def commit(repo: Path, version: str, msg: str) -> str:
    (repo / "VERSION").write_text(version + "\n")
    (repo / "docker-compose.yml").write_text("name: vexora\n")
    sh(repo, "add", "-A")
    sh(repo, "commit", "-q", "-m", msg)
    return sh(repo, "rev-parse", "HEAD")


class Docker:
    def __init__(self, *, build_ok: bool = True, new_healthy: bool = True) -> None:
        self.cmds: list[str] = []
        self.build_ok, self.new_healthy = build_ok, new_healthy
        self.tag = OLD  # what vexora-api:dev points to
        self.running = OLD

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        c = " ".join(cmd)
        self.cmds.append(c)
        if "image inspect" in c:
            return 0, self.tag
        if c.endswith("build api web"):
            if not self.build_ok:
                return 1, "build error"
            self.tag = NEW
            return 0, "built"
        if c.startswith("docker tag"):
            self.tag = cmd[2]
            return 0, ""
        if "ps --services" in c:
            return 0, "api\nworker\nweb\nsyslog\npostgres\n"
        if "up -d --no-deps --no-build" in c:
            self.running = self.tag
            return 0, "recreated"
        if "ps -q api" in c:
            return 0, "cid\n"
        if c.startswith("docker inspect"):
            ok = self.new_healthy if self.running == NEW else True
            return 0, f"{self.running} {'healthy' if ok else 'unhealthy'}"
        return 0, ""


@pytest.fixture
def repos(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    origin = tmp_path / "origin.git"
    sh(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    dev = tmp_path / "dev"
    sh(tmp_path, "clone", "-q", str(origin), str(dev))
    sh(dev, "checkout", "-q", "-b", "main")
    first = commit(dev, "1.0.0", "first")
    sh(dev, "push", "-q", "origin", "main")
    project = tmp_path / "project"
    sh(tmp_path, "clone", "-q", "-b", "main", str(origin), str(project))
    (project / ".env").write_text("VEXORA_SECRET_KEY=x\n")
    monkeypatch.setattr(up, "UPDATES", tmp_path / "updates")
    monkeypatch.setattr(up, "PROJECT", project)
    monkeypatch.setattr(up, "HEALTH_TIMEOUT", 1)
    monkeypatch.setattr(up.time, "sleep", lambda s: None)
    return dev, project, first


def gjob(target: str) -> dict[str, Any]:
    return {"id": "g1", "version": "1.1.0", "source": "git", "target": target}


def test_check_reports_pending_commits_without_credentials(repos) -> None:  # type: ignore[no-untyped-def]
    dev, project, first = repos
    sh(project, "remote", "set-url", "origin", f"https://bot:secret-token@{dev.parent}/origin.git")
    assert "secret-token" not in json.dumps(up.git_check(fetch=False))
    sh(project, "remote", "set-url", "origin", str(dev.parent / "origin.git"))
    new = commit(dev, "1.1.0", "Add brand monitoring")
    sh(dev, "push", "-q", "origin", "main")
    st = up.git_check()
    assert st["behind"] == 1 and st["ahead"] == 0 and st["dirty"] == []
    assert st["head"]["sha"] == first and st["remote_head"]["sha"] == new
    assert st["remote_head"]["version"] == "1.1.0"
    assert st["commits"][0]["subject"] == "Add brand monitoring"
    assert json.loads((up.UPDATES / "git.json").read_text())["behind"] == 1
    assert up.sanitize("https://u:tok@github.com/x.git") == "https://github.com/x.git"


def test_install_fast_forwards_builds_migrates_and_switches(repos) -> None:  # type: ignore[no-untyped-def]
    dev, project, _ = repos
    new = commit(dev, "1.1.0", "next")
    sh(dev, "push", "-q", "origin", "main")
    d = Docker()
    res = up.GitJob(gjob(new), d).apply()
    assert res["state"] == "succeeded", res
    assert [s["step"] for s in res["steps"]] == [
        "fetch",
        "verify",
        "signatures",
        "preflight",
        "checkout",
        "build",
        "backup",
        "migrate",
        "switch",
        "health",
    ]
    assert sh(project, "rev-parse", "HEAD") == new
    switch = next(c for c in d.cmds if "up -d --no-deps --no-build" in c)
    assert switch.endswith("api worker web syslog")  # a running optional service follows
    assert json.loads((up.UPDATES / "git.json").read_text())["behind"] == 0


def test_failed_build_returns_to_the_previous_commit(repos) -> None:  # type: ignore[no-untyped-def]
    dev, project, first = repos
    new = commit(dev, "1.1.0", "broken")
    sh(dev, "push", "-q", "origin", "main")
    d = Docker(build_ok=False)
    res = up.GitJob(gjob(new), d).apply()
    assert res["state"] == "failed" and "build failed" in res["error"]
    assert sh(project, "rev-parse", "HEAD") == first
    assert not any("pg_dump" in c or "migrate" in c or "--no-build" in c for c in d.cmds)


def test_unhealthy_version_rolls_back_code_and_images(repos) -> None:  # type: ignore[no-untyped-def]
    dev, project, first = repos
    new = commit(dev, "1.1.0", "unhealthy")
    sh(dev, "push", "-q", "origin", "main")
    d = Docker(new_healthy=False)
    res = up.GitJob(gjob(new), d).apply()
    assert res["state"] == "failed"
    assert sh(project, "rev-parse", "HEAD") == first
    assert d.running == OLD  # previous image re-tagged and containers recreated on it
    assert any(s["step"] == "rollback health" and s["ok"] for s in res["steps"])


def test_refuses_local_changes_moved_branch_and_non_fast_forward(repos) -> None:  # type: ignore[no-untyped-def]
    dev, project, _ = repos
    new = commit(dev, "1.1.0", "next")
    sh(dev, "push", "-q", "origin", "main")
    (project / "VERSION").write_text("hand edited\n")
    res = up.GitJob(gjob(new), Docker()).apply()
    assert "local changes" in res["error"]
    sh(project, "checkout", "-q", "--", "VERSION")
    assert "moved since the check" in up.GitJob(gjob("a" * 40), Docker()).apply()["error"]
    commit(project, "9.9.9", "local hotfix on the server")
    res = up.GitJob(gjob(new), Docker()).apply()
    assert "not a fast-forward" in res["error"]
    assert "invalid target" in up.GitJob(gjob("main; rm -rf /"), Docker()).apply()["error"]
