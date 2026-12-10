"""Code steps: static review, provenance rules, the sandbox runner's job execution and the
file protocol between API/worker and runner. Runs on Windows too (rlimits only on POSIX)."""

from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from tests.conftest import SYSTEM, login, make_user
from vexora.ai_intelligence.skills import auto, engine, sandbox, service
from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.models import Skill
from vexora.api.errors import PermissionDenied, ValidationFailed
from vexora.db.session import get_sessionmaker

CODE = (
    "import statistics\n"
    "xs = [len(v) for v in INPUT['values']]\n"
    "print('debug goes to stderr')\n"
    "RESULT = {'count': len(xs), 'mean_length': statistics.mean(xs)}\n"
)


def code_manifest(key: str, code: str = CODE, **step: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "key": key,
        "name": "Value statistics",
        "version": "1.0.0",
        "publisher": "Acme SOC",
        "description": "Counts values with Python in the sandbox.",
        "inputs": {"value": {"type": "string", "label": "Value"}},
        "permissions": ["skills.execute"],
        "steps": [
            {
                "id": "calc",
                "tool": "sandbox.python",
                "title": "Statistics",
                "with": {"code": code, "input": {"values": ["{{ inputs.value }}", "ab"]}, **step},
            }
        ],
        "output": {"stats": "steps.calc.result"},
    }


# --------------------------------------------------------------------------- static review


def test_review_flags_code_steps_and_rejects_unsafe_code() -> None:
    r = mf.review(code_manifest("acme.code-ok"))
    assert r["ok"], r["errors"]
    assert r["summary"]["runs_code"] is True
    assert any(w.startswith("Runs code in the sandbox") for w in r["warnings"])
    assert mf.review({**code_manifest("acme.x")})["summary"]["permissions"] == ["skills.execute"]

    def errors(code: Any, **step: Any) -> list[str]:
        return mf.review(code_manifest("acme.bad", code, **step))["errors"]

    assert any("references" in e for e in errors("RESULT = '{{ inputs.value }}'"))
    assert any("'os'" in e for e in errors("import os\nRESULT = 1"))
    assert any("'subprocess'" in e for e in errors("from subprocess import run"))
    assert any("__import__" in e for e in errors("m = __import__('o' + 's')"))
    assert any("__subclasses__" in e for e in errors("x = object.__subclasses__()"))
    assert any("'open'" in e for e in errors("f = open('/etc/passwd')"))
    assert any("does not parse" in e for e in errors("def ("))
    assert any("longer than" in e for e in errors("x = 1\n" * 4000))
    assert any("timeout" in e for e in errors(CODE, timeout=99))
    assert sandbox.check_code("from urllib.parse import quote\nRESULT = quote('a b')") == []
    assert sandbox.check_code("import urllib.request") != []


async def test_code_skills_only_from_signed_or_custom_sources() -> None:
    m = code_manifest(f"acme.code-src-{uuid.uuid4().hex[:6]}")
    async with get_sessionmaker()() as db:
        for source in ("bundled", "community", "skill_md"):
            with pytest.raises(ValidationFailed) as exc:
                await service.install(db, SYSTEM, m, source=source)
            assert exc.value.code == "code_not_allowed"
        s = await service.install(db, SYSTEM, m, source="custom")
        assert s.enabled is False  # custom: needs skills.manage to enable
        await db.rollback()
    # defence in depth: the engine refuses code from any other source, before running anything
    row = Skill(id=uuid.uuid4(), skill_key=m["key"], manifest=m, source="bundled", enabled=True)
    with pytest.raises(PermissionDenied):
        await engine.run(None, row, {"value": "x"}, auth=auto.SystemAuth())  # type: ignore[arg-type]


# --------------------------------------------------------------------------- runner: one job


def job(code: str, data: Any = None, timeout: int = 5) -> dict[str, Any]:
    return {"id": uuid.uuid4().hex, "code": code, "input": data, "timeout": timeout}


def test_execute_job_success_and_failures(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    ok = sandbox.execute_job(job(CODE, {"values": ["abc", "d"]}), tmp_root=str(tmp_path))
    assert ok["status"] == "ok", ok
    assert ok["output"] == {"count": 2, "mean_length": 2}
    assert "debug goes to stderr" in ok["stderr"]  # print() never corrupts the JSON

    t0 = time.monotonic()
    slow = sandbox.execute_job(job("while True:\n    pass", timeout=1), tmp_root=str(tmp_path))
    assert slow["status"] == "timeout" and time.monotonic() - t0 < 10

    err = sandbox.execute_job(job("raise ValueError('boom')"), tmp_root=str(tmp_path))
    assert err["status"] == "error" and "ValueError: boom" in err["error"]

    big = sandbox.execute_job(job("RESULT = 'x' * 100000"), tmp_root=str(tmp_path))
    assert big["status"] == "output_too_large"

    refused = sandbox.execute_job(job("import socket"), tmp_root=str(tmp_path))
    assert refused["status"] == "refused"

    # the audit hook in the child refuses files outside the job directory
    outside = tmp_path / "secret.txt"
    outside.write_text("do not read")
    (tmp_path / "jobs-root").mkdir()
    leak = sandbox.execute_job(
        job(f"import io\nRESULT = {{'x': io.open({str(outside)!r}).read()}}"),
        tmp_root=str(tmp_path / "jobs-root"),
    )
    assert leak["status"] == "error" and "outside" in leak["error"]
    inside = sandbox.execute_job(
        job("import io\nio.open('n.txt', 'w').write('hi')\nRESULT = io.open('n.txt').read()"),
        tmp_root=str(tmp_path),
    )
    assert inside["status"] == "ok" and inside["output"] == {"value": "hi"}

    # stdout that is not JSON (a broken child) is reported, never trusted
    monkeypatch.setattr(sandbox, "BOOTSTRAP", "print('not json')")
    bad = sandbox.execute_job(job("RESULT = 1"), tmp_root=str(tmp_path))
    assert bad["status"] == "bad_output"


@pytest.mark.skipif(not sandbox.rlimits_supported(), reason="rlimits need POSIX (resource)")
def test_execute_job_memory_limit(tmp_path: Path) -> None:
    limits = sandbox.Limits(memory_bytes=256 * 1024 * 1024)
    r = sandbox.execute_job(
        job("x = bytearray(1024 * 1024 * 1024)\nRESULT = len(x)"),
        limits=limits,
        tmp_root=str(tmp_path),
    )
    assert r["status"] == "error" and "MemoryError" in r["error"]


# --------------------------------------------------------------------------- runner protocol


def start_runner(root: Path) -> tuple[threading.Thread, threading.Event]:
    stop = threading.Event()
    t = threading.Thread(target=sandbox.run_runner, args=(root,), kwargs={"stop": stop})
    t.start()
    deadline = time.monotonic() + 10
    while not (root / "heartbeat.json").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    return t, stop


async def test_runner_protocol_and_unavailable_runner(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    root = tmp_path / "sandbox"
    root.mkdir()
    monkeypatch.setattr(sandbox, "sandbox_dir", lambda: root)
    st = sandbox.status(root)
    assert st["configured"] and not st["available"] and "no heartbeat" in st["reason"]
    with pytest.raises(sandbox.SandboxUnavailable):
        await sandbox.run_code(CODE, {"values": ["a"]})

    t, stop = start_runner(root)
    try:
        assert sandbox.status(root)["available"]
        res = await sandbox.run_code(CODE, {"values": ["abcd", "ab"]}, 5)
        assert res["result"] == {"count": 2, "mean_length": 3}
        with pytest.raises(sandbox.SandboxFailed, match="timeout"):
            await sandbox.run_code("while True:\n    pass", None, 1)
        # nothing of a finished job stays in the shared directory
        assert not any((root / "jobs").iterdir()) and not any((root / "results").iterdir())
        # a result that names another job is rejected
        job_id = sandbox.submit(root, "RESULT = 1", None, 1)
        (root / "results" / f"{job_id}.json").write_text(json.dumps({"job_id": "other"}))
        assert "does not belong" in (sandbox.collect(root, job_id) or {}).get("error", "")
    finally:
        stop.set()
        t.join(timeout=10)


async def test_code_skill_via_api(app, tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    root = tmp_path / "sandbox"
    root.mkdir()
    monkeypatch.setattr(sandbox, "sandbox_dir", lambda: root)
    key = f"acme.code-api-{uuid.uuid4().hex[:6]}"
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(adm, await make_user("administrator"))
        await login(eng, await make_user("security_engineer"))
        await login(l2, await make_user("soc_analyst_l2"))
        r = await eng.post("/api/v1/skills/custom", json={"manifest": code_manifest(key)})
        assert r.status_code == 201, r.text
        s = r.json()
        assert s["runs_code"] and not s["enabled"]
        assert s["orchestrator"]["runnable"] is False  # agents never run code skills
        assert (
            await adm.put(f"/api/v1/skills/{s['id']}/agents", json={"agents": ["triage_analyst"]})
        ).status_code == 422
        assert (
            await eng.post(f"/api/v1/skills/{s['id']}/enabled", json={"enabled": True})
        ).status_code == 403  # enabling needs skills.manage
        st = (await l2.get("/api/v1/skills/sandbox/status")).json()
        assert st["configured"] and not st["available"]
        r = await adm.post(f"/api/v1/skills/{s['id']}/enabled", json={"enabled": True})
        assert r.status_code == 200 and "sandbox runner is not available" in r.json()["warnings"][0]

        # without a runner the step fails with a clear reason; nothing runs in the API
        run = await l2.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"value": "abc"}})
        body = run.json()
        assert body["status"] == "failed" and "sandbox runner not available" in body["error"]

        th, stop = start_runner(root)
        try:
            assert (await l2.get("/api/v1/skills/sandbox/status")).json()["available"]
            run = await l2.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"value": "abc"}})
            body = run.json()
            assert body["status"] == "succeeded", body
            assert body["output"] == {"stats": {"count": 2, "mean_length": 2.5}}
        finally:
            stop.set()
            th.join(timeout=10)
