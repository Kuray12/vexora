"""Agent Hub: SOC agent profiles (enable, persona, tools, rounds) and skill assignment."""

from __future__ import annotations

import json

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.copilot import agent
from vexora.ai_intelligence.copilot.models import CopilotAgentProfile
from vexora.db.session import get_sessionmaker


async def _reset() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(CopilotAgentProfile))
        await db.commit()


def test_disabled_agent_falls_back_to_investigator() -> None:
    assert agent.route("hunt for beacons", None, {"investigator", "triage"})[0] == "investigator"
    key, why = agent.route("anything", "hunt", {"investigator"})
    assert key == "investigator" and "disabled" in why


async def test_hub_lists_agents_and_admin_can_configure(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as admin,
            AsyncClient(transport=t, base_url="http://testserver") as l2,
        ):
            await login(admin, await make_user("super_admin"))
            await login(l2, await make_user("soc_analyst_l2"))
            hub = (await l2.get("/api/v1/copilot/agents")).json()
            keys = [a["key"] for a in hub["agents"]]
            assert keys == ["triage", "investigator", "responder", "intel", "hunter"]
            assert [c["level"] for c in hub["chain"]] == ["L1", "L2", "L3"]
            inv = next(a for a in hub["agents"] if a["key"] == "investigator")
            assert inv["can_disable"] is False and inv["tool_count"] == hub["tool_total"] > 0
            catalog = (await l2.get("/api/v1/copilot/agents/tools")).json()
            assert all(x["group"] for x in catalog)

            body = {"enabled": False, "persona": None, "tools": None, "rounds": None}
            assert (await l2.put("/api/v1/copilot/agents/hunter", json=body)).status_code == 403
            assert (
                await admin.put("/api/v1/copilot/agents/investigator", json=body)
            ).status_code == 422
            bad = await admin.put(
                "/api/v1/copilot/agents/triage",
                json=body | {"enabled": True, "tools": ["no.such_tool"]},
            )
            assert bad.status_code == 422
            r = await admin.put("/api/v1/copilot/agents/hunter", json=body)
            assert r.status_code == 200
            ok = await admin.put(
                "/api/v1/copilot/agents/triage",
                json={
                    "enabled": True,
                    "persona": "You are a careful L1 analyst.",
                    "tools": ["alerts.overview"],
                    "rounds": 1,
                },
            )
            assert ok.status_code == 200
            hub = (await l2.get("/api/v1/copilot/agents")).json()
            tri = next(a for a in hub["agents"] if a["key"] == "triage")
            assert tri["customized"] and tri["tool_count"] == 1 and tri["rounds"] == 1
            assert next(a for a in hub["agents"] if a["key"] == "hunter")["enabled"] is False

            # the run honours the profile: hunter disabled -> investigator; triage limited to
            # one tool and one round
            r1 = {
                "thought": "t",
                "tool_calls": [
                    {"tool": "alerts.overview", "value": "24", "reason": "ok"},
                    {"tool": "ti.lookup", "value": "45.33.32.156", "reason": "not in profile"},
                ],
                "enough_evidence": True,
                "escalate": False,
            }
            ans = {
                "answer": "done",
                "evidence_ids": ["E1"],
                "confidence": "low",
                "limitations": [],
                "follow_up_questions": [],
            }
            done = {"thought": "-", "tool_calls": [], "enough_evidence": True, "escalate": False}
            active_provider["fake"] = FakeProvider([r1, ans, done, ans])
            res = await l2.post(
                "/api/v1/copilot/agent/stream", json={"question": "triage this", "mode": "triage"}
            )
            ev = [json.loads(x[6:]) for x in res.text.splitlines() if x.startswith("data: ")]
            steps = [e for e in ev if e["type"] == "step" and e["status"] != "running"]
            assert [s["status"] for s in steps] == ["done", "error"]
            assert steps[1]["error"] == "tool not available to you"
            prompt = active_provider["fake"].calls[0]["messages"][0]["content"]
            assert "careful L1 analyst" in prompt
            ev2 = [
                json.loads(x[6:])
                for x in (
                    await l2.post(
                        "/api/v1/copilot/agent/stream",
                        json={"question": "hunt please", "mode": "hunt"},
                    )
                ).text.splitlines()
                if x.startswith("data: ")
            ]
            assert ev2[0]["agent"]["key"] == "investigator"

            skills = (await l2.get("/api/v1/copilot/agents/triage/skills")).json()
            assert isinstance(skills, list)
            if skills:
                k = skills[0]["key"]
                assert (
                    await l2.put("/api/v1/copilot/agents/triage/skills", json={"skill_keys": [k]})
                ).status_code == 403
                r = await admin.put(
                    "/api/v1/copilot/agents/triage/skills", json={"skill_keys": [k]}
                )
                assert r.json()["assigned"] == [k]
                again = (await admin.get("/api/v1/copilot/agents/triage/skills")).json()
                assert next(s for s in again if s["key"] == k)["assigned"] is True
                await admin.put("/api/v1/copilot/agents/triage/skills", json={"skill_keys": []})
    finally:
        await _reset()
