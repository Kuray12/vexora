"""Import from skills.sh / GitHub links (GitHub mocked; no network)."""

from __future__ import annotations

import base64
import io
import zipfile

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from vexora.ai_intelligence.skills import remote
from vexora.ai_intelligence.skills.models import Skill
from vexora.db.session import get_sessionmaker

SHA = "a" * 40
SKILL = """---
name: test-remote-triage
description: Triage methodology used only by the remote import test.
license: Apache-2.0
---

# Remote triage

Check the alert, then the asset.
"""
FILES = {
    "skills/test-remote-triage/SKILL.md": SKILL,
    "skills/test-remote-triage/references/notes.md": "# Notes\n",
    "skills/test-remote-triage/scripts/run.py": "print('never downloaded')\n",
    "skills/other/SKILL.md": SKILL.replace("test-remote-triage", "other"),
    "LICENSE": "Apache License 2.0\n",
}


@pytest.fixture
def github(monkeypatch):  # type: ignore[no-untyped-def]
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        seen.append(u)
        assert req.url.host in ("api.github.com", "raw.githubusercontent.com")
        if u.endswith("/repos/acme/soc-skills"):
            return httpx.Response(200, json={"default_branch": "main"})
        if u.endswith("/commits/main"):
            return httpx.Response(200, json={"sha": SHA})
        if "/git/trees/" in u:
            return httpx.Response(200, json={"tree": [{"path": p, "type": "blob"} for p in FILES]})
        if u.startswith(f"https://raw.githubusercontent.com/acme/soc-skills/{SHA}/"):
            path = u.split(f"{SHA}/", 1)[1]
            return httpx.Response(200, text=FILES[path])
        return httpx.Response(404)

    real = httpx.AsyncClient

    def client(*a, **kw):  # type: ignore[no-untyped-def]
        kw["transport"] = httpx.MockTransport(handler)
        return real(*a, **kw)

    monkeypatch.setattr(remote.httpx, "AsyncClient", client)
    return seen


def test_parse_links() -> None:
    s = remote.parse_source("https://skills.sh/acme/soc-skills/test-remote-triage")
    assert (s.owner, s.repo, s.skill) == ("acme", "soc-skills", "test-remote-triage")
    g = remote.parse_source("https://github.com/acme/soc-skills/tree/main/skills/x")
    assert g.path == "skills/x/SKILL.md" and g.ref == "main"
    assert remote.parse_source("acme/soc-skills").skill is None
    for bad in (
        "https://evil.example/acme/x",
        "file:///etc/passwd",
        "https://github.com/acme/x/blob/main/../../etc",
    ):
        with pytest.raises(remote.RemoteError):
            remote.parse_source(bad)


async def test_list_and_fetch_markdown_only(github) -> None:  # type: ignore[no-untyped-def]
    listed = await remote.list_skills("https://skills.sh/acme/soc-skills/test-remote-triage")
    assert listed["commit"] == SHA and len(listed["skills"]) == 2
    assert listed["selected"] == "skills/test-remote-triage/SKILL.md"
    got = await remote.fetch("https://skills.sh/acme/soc-skills/test-remote-triage")
    names = zipfile.ZipFile(io.BytesIO(base64.b64decode(got["zip_b64"]))).namelist()
    assert sorted(names) == ["LICENSE.txt", "SKILL.md", "references/notes.md"]
    assert not any("scripts/run.py" in u for u in github)  # scripts are never downloaded
    assert got["provenance"]["source_url"].endswith(
        f"/blob/{SHA}/skills/test-remote-triage/SKILL.md"
    )


async def test_api_import_installs_disabled_and_pinned(app, github) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("super_admin"))
        src = {"source": "https://skills.sh/acme/soc-skills/test-remote-triage"}
        try:
            pv = (await c.post("/api/v1/skills/import/remote/preview", json=src)).json()
            assert pv["source"]["commit"] == SHA and pv["license_text"]
            r = await c.post("/api/v1/skills/import/remote", json=src)
            assert r.status_code == 201, r.text
            body = r.json()
            assert body["enabled"] is False
            assert (await c.post("/api/v1/skills/import/remote", json=src)).status_code == 409
            bad = await c.post(
                "/api/v1/skills/import/remote/list", json={"source": "https://evil.example/x/y"}
            )
            assert bad.status_code == 422
        finally:
            async with get_sessionmaker()() as db:
                await db.execute(delete(Skill).where(Skill.skill_key == "md.test-remote-triage"))
                await db.commit()
