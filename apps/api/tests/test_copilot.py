"""Platform-wide AI Copilot (mock model only; no billed calls)."""

from __future__ import annotations

import json

from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.copilot import service
from vexora.ai_intelligence.llm.models import AIProvider
from vexora.db.session import get_sessionmaker


def test_indicator_extraction() -> None:
    found = service.indicators(
        "Is 45.33.32.156 or evil-c2.example.com bad? hash " + "a" * 64 + ", see you at 10."
    )
    assert ("ip", "45.33.32.156") in found and ("domain", "evil-c2.example.com") in found
    assert ("file_hash", "a" * 64) in found and all(v != "10" for _, v in found)


async def test_plan_tools_answer_and_citations(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    plan = {
        "tool_calls": [
            {"tool": "ti.lookup", "value": "45.33.32.156", "reason": "IP in question"},
            {"tool": "alerts.overview", "value": "24", "reason": "context"},
            {"tool": "siem.find_value", "value": "45.33.32.156", "reason": "not allowed for L1"},
            {"tool": "ti.lookup", "value": "45.33.32.156", "reason": "duplicate"},
        ]
    }
    answer = {
        "answer": "No TI match for the IP; 0 alerts in 24 h.",
        "evidence_ids": ["E1", "E7"],
        "confidence": "medium",
        "limitations": ["no match is not proof"],
        "follow_up_questions": ["Check reputation?"],
    }
    active_provider["fake"] = FakeProvider([plan, answer])
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as viewer,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(viewer, await make_user("viewer"))
        tools = {x["name"] for x in (await l1.get("/api/v1/copilot/tools")).json()}
        assert "ti.lookup" in tools and "alerts.overview" in tools
        r = await l1.post("/api/v1/copilot/ask", json={"question": "Is 45.33.32.156 malicious?"})
        assert r.status_code == 200, r.text
        m = r.json()["message"]
        d = m["data"]
        assert m["content"].startswith("No TI match") and d["mode"] == "ai"
        assert [x.get("id") for x in d["tools"] if "id" in x] == ["E1", "E2"]
        if "siem.find_value" not in tools:
            assert any(
                x["tool"] == "siem.find_value" and "not available" in x["error"] for x in d["tools"]
            )
        assert d["evidence_ids"] == ["E1"] and "E7" in d["validation"][0]
        assert d["evidence"]["E2"]["tool"] == "alerts.overview"
        plan_prompt = active_provider["fake"].calls[0]["messages"][0]["content"]
        assert "alerts.overview" in plan_prompt
        cid = r.json()["conversation"]["id"]
        # private: other users cannot read it; viewers cannot use the copilot
        assert (await l2.get(f"/api/v1/copilot/conversations/{cid}")).status_code == 404
        assert (
            await viewer.post("/api/v1/copilot/ask", json={"question": "hi"})
        ).status_code == 403
        conv = (await l1.get(f"/api/v1/copilot/conversations/{cid}")).json()
        assert [x["role"] for x in conv["messages"]] == ["user", "assistant"]
        assert (await l1.delete(f"/api/v1/copilot/conversations/{cid}")).status_code == 204


async def test_without_ai_provider_it_still_looks_up_indicators(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await db.execute(update(AIProvider).values(active=False))
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l2"))
        r = await c.post("/api/v1/copilot/ask", json={"question": "check 45.33.32.157 please"})
        d = r.json()["message"]["data"]
        assert (
            d["mode"] == "lookup_only"
            and "AI answer is unavailable" in r.json()["message"]["content"]
        )
        assert {x["tool"] for x in d["tools"]} >= {"ti.lookup", "alerts.search", "ti.ip_reputation"}
        assert json.dumps(d["evidence"]).count("45.33.32.157") >= 1


async def test_copilot_runs_enabled_skills_and_applies_methodology(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    from sqlalchemy import delete, select

    from tests.conftest import SYSTEM
    from vexora.ai_intelligence.skills import community
    from vexora.ai_intelligence.skills import service as skills
    from vexora.ai_intelligence.skills.models import Skill, SkillRun

    async with get_sessionmaker()() as db:
        await db.execute(
            delete(Skill).where(
                Skill.skill_key.in_(
                    [
                        "vexora.ioc-triage",
                        "community.meltedinhex.enriching-iocs-with-threat-intel-sources",
                    ]
                )
            )
        )
        await db.commit()
        await skills.install(db, SYSTEM, skills.bundled("vexora.ioc-triage"), source="bundled")
        e = community.entry("community.meltedinhex.enriching-iocs-with-threat-intel-sources")
        s = await skills.install(db, SYSTEM, community.manifest(e), source="community")
        await db.commit()
        assert {"copilot.triage", "copilot.intel"} <= set(s.agents)
    plan = {
        "tool_calls": [
            {
                "tool": "skill:vexora.ioc-triage",
                "value": "45.33.32.158",
                "reason": "triage the indicator",
            }
        ]
    }
    answer = {
        "answer": "Triage done.",
        "evidence_ids": ["E1"],
        "confidence": "medium",
        "limitations": [],
        "follow_up_questions": [],
    }
    active_provider["fake"] = FakeProvider([plan, answer])  # a 3rd AI call would fail
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l2"))
        tools = {t["name"] for t in (await c.get("/api/v1/copilot/tools")).json()}
        agents = {a["key"] for a in (await c.get("/api/v1/skills/agents")).json()}
        assert "copilot" in agents
        r = await c.post(
            "/api/v1/copilot/ask",
            json={"question": "Enrich IOC 45.33.32.158 with our threat intel sources"},
        )
        d = r.json()["message"]["data"]
        assert d["evidence"]["E1"]["tool"] == "skill:vexora.ioc-triage"
        res = d["evidence"]["E1"]["result"]
        assert res["status"] in ("succeeded", "partial") and res["skill"] == "Indicator triage"
        assert any(x["status"] == "skipped" for x in res["steps"])  # its AI step is not run
        assert [x["key"] for x in d["skills_applied"]] == [
            "community.meltedinhex.enriching-iocs-with-threat-intel-sources"
        ]
        answer_prompt = active_provider["fake"].calls[1]["messages"][0]["content"]
        assert '<skill name="enriching-iocs-with-threat-intel-sources"' in answer_prompt
    assert "skill:vexora.ioc-triage" in tools
    async with get_sessionmaker()() as db:
        assert await db.scalar(select(SkillRun).where(SkillRun.skill_key == "vexora.ioc-triage"))
        await db.execute(delete(Skill).where(Skill.source == "community"))
        await db.commit()


async def test_quick_ask_with_page_context_resolves_this_alert(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    from tests.test_ai import make_run_with_alerts

    _, ids = await make_run_with_alerts(n_related=1)
    aid = str(ids[0])
    plan = {"tool_calls": [{"tool": "alert.get", "value": aid, "reason": "the alert on screen"}]}
    answer = {
        "answer": "It is a brute-force alert.",
        "evidence_ids": ["E1"],
        "confidence": "high",
        "limitations": [],
        "follow_up_questions": [],
    }
    active_provider["fake"] = FakeProvider([plan, answer])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l2"))
        r = await c.post(
            "/api/v1/copilot/ask", json={"question": "Explain this alert", "page": f"/alerts/{aid}"}
        )
        d = r.json()["message"]["data"]
        assert d["evidence"]["E1"]["tool"] == "alert.get"
        assert d["evidence"]["E1"]["result"]["id"] == aid
        prompt = active_provider["fake"].calls[0]["messages"][0]["content"]
        assert f"'this alert' refers to alert id {aid}" in prompt
        # the quick panel's conversation is the same history as the Copilot page
        convs = (await c.get("/api/v1/copilot/conversations")).json()
        assert convs[0]["id"] == r.json()["conversation"]["id"]
    assert service.page_context("/dashboard") == {"page": "/dashboard"}


async def test_every_read_tool_runs_on_real_data() -> None:
    """Smoke-run each copilot tool against the test database (no AI, no external calls)."""
    from tests.conftest import SYSTEM
    from tests.test_ai import make_run_with_alerts
    from vexora.ai_intelligence.skills import tools as sk
    from vexora.core.rbac.registry import ALL_PERMISSION_CODES

    _, ids = await make_run_with_alerts(n_related=1)
    aid = str(ids[0])
    allowed = service.available_tools(ALL_PERMISSION_CODES)
    args = {
        "alert.get": aid,
        "alerts.list": "severity=medium hours=720",
        "timeline": aid,
        "ioc.search": "",
        "threat_actor": "",
        "investigations.list": "",
        "alerts.overview": "48",
        "vulns.overview": "",
        "integrations.health": "",
        "hunting.history": "",
        "incidents.open": "",
        "response.pending": "",
    }
    async with get_sessionmaker()() as db:
        ctx = sk.Context(
            db=db, permissions=ALL_PERMISSION_CODES, actor=SYSTEM, user_id=None, ai_available=False
        )
        for name, value in args.items():
            t = allowed[name]
            out = await t.run(ctx, **service._arg(t, value))
            assert isinstance(out, dict), name
        full = await allowed["alert.get"].run(ctx, alert_id=aid)
        assert full["id"] == aid and "context" in full and "related" in full["context"]
        tl = await allowed["timeline"].run(ctx, of=aid)
        assert tl["seed"]["kind"] == "alert" and tl["events"]
        lst = await allowed["alerts.list"].run(ctx, filters="severity=medium hours=720")
        assert all(a["severity"] == "medium" for a in lst["alerts"])
        assert "matches" in await allowed["ioc.search"].run(ctx, query="evil")
        assert "found" in await allowed["threat_actor"].run(ctx, name="apt")
        health = await allowed["integrations.health"].run(ctx)
        assert "connectors" in health and "ai_provider" in health
        try:
            await allowed["timeline"].run(ctx, of="no-such-entity.invalid")
        except sk.ToolError as exc:
            assert "no alert, investigation or entity" in str(exc)
    l1 = frozenset({"alerts.read", "ai.execute"})
    assert "integrations.health" not in service.available_tools(l1)
    assert "alert.get" in service.available_tools(l1)
