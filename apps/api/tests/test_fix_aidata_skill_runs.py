"""Skill run inputs and outputs: visible to the owner or to holders of the tools' permissions."""

from __future__ import annotations

import uuid

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from vexora.ai_intelligence.skills.models import SkillRun
from vexora.db.session import get_sessionmaker

SECRET = "AIDATA-SKILLRUN-MARK"


async def _run(user_id: uuid.UUID | None, *, tool: str = "alerts.search") -> uuid.UUID:
    rid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            SkillRun(
                id=rid,
                skill_key="aidata.test",
                skill_name="AIDATA test skill",
                version="1.0.0",
                inputs={"indicator": f"{SECRET}-input"},
                status="failed",
                steps=[
                    {
                        "id": "a",
                        "title": "Search",
                        "tool": tool,
                        "status": "ok",
                        "output": {"items": [{"title": f"{SECRET}-alert"}]},
                        "duration_ms": 3,
                    },
                    {
                        "id": "b",
                        "title": "Summarise",
                        "tool": "ai.summarize",
                        "status": "skipped",
                        "reason": "you do not hold ai.execute (optional step)",
                    },
                ],
                output=None,
                error=f"step 'a' failed: {SECRET}-error",
                user_id=user_id,
                triggered_by="user" if user_id else "orchestrator",
            )
        )
        await db.commit()
    return rid


async def test_skill_run_data_restricted_to_owner_or_tool_permission_holders(app) -> None:  # type: ignore[no-untyped-def]
    owner_u = await make_user("administrator")
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as owner,
        AsyncClient(transport=t, base_url="http://testserver") as admin,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(owner, owner_u)
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))

        user_run = await _run(owner_u.id)
        orch_run = await _run(None)

        # The owner always sees their own run, even without alerts.read.
        mine = (await owner.get(f"/api/v1/skills/runs/{user_run}")).json()
        assert mine["redacted"] is False and SECRET in str(mine)

        # Another administrator (skills.read, no alerts.read) gets metadata only.
        for rid in (user_run, orch_run):
            r = await admin.get(f"/api/v1/skills/runs/{rid}")
            assert r.status_code == 200
            body = r.json()
            assert body["redacted"] is True and SECRET not in r.text
            assert body["inputs"] is None and body["output"] is None
            assert [s["tool"] for s in body["steps"]] == ["alerts.search", "ai.summarize"]
            assert "output" not in body["steps"][0]
            assert body["skill_key"] == "aidata.test" and body["status"] == "failed"
        listed = await admin.get("/api/v1/skills/runs", params={"page_size": 100})
        ours = [i for i in listed.json()["items"] if i["id"] in {str(user_run), str(orch_run)}]
        assert len(ours) == 2 and all(i["redacted"] and i["inputs"] is None for i in ours)
        assert SECRET not in listed.text

        # A reader holding every permission of the tools that ran sees the data,
        # including orchestrator runs. Skipped steps do not count.
        for rid in (user_run, orch_run):
            body = (await l2.get(f"/api/v1/skills/runs/{rid}")).json()
            assert body["redacted"] is False and SECRET in str(body["steps"])
        listed = (await l2.get("/api/v1/skills/runs", params={"page_size": 100})).json()
        assert any(i["id"] == str(orch_run) and i["inputs"] for i in listed["items"])


async def test_skill_run_with_unknown_tool_fails_closed(app) -> None:  # type: ignore[no-untyped-def]
    rid = await _run(None, tool="retired.tool")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("super_admin"))
        body = (await c.get(f"/api/v1/skills/runs/{rid}")).json()
        assert body["redacted"] is True and SECRET not in str(body)
