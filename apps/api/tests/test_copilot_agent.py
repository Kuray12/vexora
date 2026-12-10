"""Live SOC agent (streamed rounds, escalation, persistence). Mock model only."""

from __future__ import annotations

import json

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.copilot import agent
from vexora.api.context import Actor


def events(text: str) -> list[dict]:  # type: ignore[type-arg]
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]


def test_routing_by_mode_and_question() -> None:
    assert agent.route("anything", "hunt")[0] == "hunter"
    assert agent.route("Investigate the alert spike and lateral movement", None)[0] == "hunter"
    assert agent.route("Which incidents need containment?", None)[0] == "responder"
    assert agent.route("Tell me about APT28 and its IOCs", None)[0] == "intel"
    assert agent.route("hello there", None)[0] == "investigator"


def test_summarize_is_short() -> None:
    assert agent.summarize({"total": 5, "alerts": [1, 2], "status": "ok"}) == (
        "total 5, 2 alerts, status ok"
    )
    assert agent.summarize([1, 2, 3]) == "3 items"


async def test_agent_streams_rounds_escalates_and_persists(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    r1 = {
        "thought": "Check TI for the IP first.",
        "tool_calls": [{"tool": "ti.lookup", "value": "45.33.32.156", "reason": "IP"}],
        "enough_evidence": False,
        "escalate": True,
    }
    r2 = {
        "thought": "Now the alert picture.",
        "tool_calls": [
            {"tool": "alerts.overview", "value": "24", "reason": "context"},
            {"tool": "ti.lookup", "value": "45.33.32.156", "reason": "duplicate, skipped"},
            {"tool": "no.such_tool", "value": "", "reason": "unknown"},
        ],
        "enough_evidence": False,
        "escalate": False,
    }
    r3 = {"thought": "Enough.", "tool_calls": [], "enough_evidence": True, "escalate": False}
    answer = {
        "answer": "Benign: no TI match, quiet 24 h.",
        "evidence_ids": ["E1", "E2", "E9"],
        "confidence": "medium",
        "limitations": [],
        "follow_up_questions": ["Hunt for the IP in SIEM?"],
    }
    active_provider["fake"] = FakeProvider([r1, r2, r3, answer])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l2"))
        r = await c.post(
            "/api/v1/copilot/agent/stream",
            json={"question": "Triage alerts for 45.33.32.156", "mode": "triage"},
        )
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        ev = events(r.text)
        types = [e["type"] for e in ev]
        assert types[0] == "start" and ev[0]["agent"]["level"] == "L1"
        assert "escalate" in types and types[-2:] == ["answer", "done"]
        esc = next(e for e in ev if e["type"] == "escalate")
        assert esc["from"] == "Triage Analyst" and esc["to"] == "Investigator"
        steps = [e for e in ev if e["type"] == "step"]
        assert [s["status"] for s in steps if s.get("id") == "E1"] == ["running", "done"]
        assert any(s["status"] == "error" and s["tool"] == "no.such_tool" for s in steps)
        assert sum(1 for s in steps if s["tool"] == "ti.lookup" and s["status"] == "running") == 1
        msg = ev[-2]["message"]
        d = msg["data"]
        assert msg["content"].startswith("Benign") and d["state"] == "completed"
        assert d["agent"]["name"] == "Investigator" and d["escalations"]
        assert d["evidence_ids"] == ["E1", "E2"] and "E9" in d["validation"][0]
        assert d["rounds"][0]["thought"] == "Check TI for the IP first."
        cid = ev[0]["conversation"]["id"]
        conv = (await c.get(f"/api/v1/copilot/conversations/{cid}")).json()
        assert [m["role"] for m in conv["messages"]] == ["user", "assistant"]
        assert conv["messages"][1]["data"]["tools"][0]["summary"]
        from sqlalchemy import select

        from vexora.core.audit.models import AuditLog
        from vexora.db.session import get_sessionmaker

        async with get_sessionmaker()() as db:
            row = await db.scalar(
                select(AuditLog).where(
                    AuditLog.action == "copilot.agent_run", AuditLog.resource_id == cid
                )
            )
        assert row is not None and row.details["escalations"] == 1


async def test_agent_without_provider_says_so(app) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import update

    from vexora.ai_intelligence.llm.models import AIProvider
    from vexora.db.session import get_sessionmaker

    async with get_sessionmaker()() as db:
        await db.execute(update(AIProvider).values(active=False))
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l1"))
        r = await c.post("/api/v1/copilot/agent/stream", json={"question": "hunt for beacons"})
        ev = events(r.text)
        assert ev[0]["agent"]["key"] == "hunter" and ev[-1] == {"type": "done", "state": "failed"}
        assert "could not finish" in ev[-2]["message"]["content"]
        viewer = await make_user("viewer")
        await login(c, viewer)
        assert (
            await c.post("/api/v1/copilot/agent/stream", json={"question": "hi there"})
        ).status_code == 403


async def test_stopping_the_stream_keeps_the_steps(active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    import uuid as _uuid

    from sqlalchemy import select

    from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage
    from vexora.core.rbac.service import effective_permissions
    from vexora.db.base import utcnow
    from vexora.db.session import get_sessionmaker

    r1 = {
        "thought": "Overview first.",
        "tool_calls": [{"tool": "alerts.overview", "value": "24", "reason": "context"}],
        "enough_evidence": False,
        "escalate": False,
    }
    active_provider["fake"] = FakeProvider([r1])
    user = await make_user("soc_analyst_l2")
    async with get_sessionmaker()() as db:
        perms = await effective_permissions(db, user.id)
        actor = Actor(user_id=user.id, label=user.email, permissions=perms)
        cid = _uuid.uuid4()
        db.add(
            CopilotConversation(
                id=cid, user_id=user.id, title="stop test", created_at=utcnow(), updated_at=utcnow()
            )
        )
        await db.commit()
    gen = agent.stream(actor, perms, cid, "Investigate the alert spike", mode="investigate")
    seen = []
    async for chunk in gen:
        seen.append(json.loads(chunk[6:]))
        if seen[-1]["type"] == "step" and seen[-1]["status"] == "done":
            break
    await gen.aclose()  # the analyst pressed Stop
    async with get_sessionmaker()() as db:
        msgs = (
            await db.scalars(
                select(CopilotMessage)
                .where(CopilotMessage.conversation_id == cid)
                .order_by(CopilotMessage.created_at)
            )
        ).all()
    assert [m.role for m in msgs] == ["user", "assistant"]
    assert (
        msgs[1].data["state"] == "stopped" and msgs[1].data["tools"][0]["tool"] == "alerts.overview"
    )
    assert "Stopped by the analyst" in msgs[1].content
