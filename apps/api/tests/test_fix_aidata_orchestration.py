"""Orchestrator runs hide alert and analysis data from callers without the source permission."""

from __future__ import annotations

import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import SYSTEM, login, make_user
from vexora.ai_intelligence.orchestration import engine
from vexora.ai_intelligence.orchestration.models import OrchestrationStep
from vexora.ai_intelligence.orchestration.triggers import EntityRef, Trigger
from vexora.db.session import get_sessionmaker


async def _alert_run(tag: str) -> uuid.UUID:
    trigger = Trigger(
        kind="security_alert",
        category="authentication",
        source_severity="high",
        signals=["brute_force", "successful_login_after_failures"],
        title=f"AIDATA-ORCH-{tag} suspicious login",
        source="wazuh",
        source_ref=f"aidata-{tag}",
        entities=[EntityRef(type="user", value=f"dummy.user.{tag}")],
    )
    async with get_sessionmaker()() as db:
        run, _ = await engine.create_run(
            db, trigger, trigger_type="event", actor=SYSTEM, idempotency_key=f"alert:aidata-{tag}"
        )
        await db.commit()
        steps = (
            await db.scalars(select(OrchestrationStep).where(OrchestrationStep.run_id == run.id))
        ).all()
        assert steps, "the alert trigger should plan at least one step"
        for s in steps:
            s.output = {"summary": f"AIDATA-ORCH-{tag} output of {s.agent_key}"}
        await db.commit()
        return run.id


async def test_alert_run_redacted_for_ai_read_without_alerts_read(app) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:8]
    rid = await _alert_run(tag)
    mark = f"AIDATA-ORCH-{tag}"
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as admin,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))

        r = await admin.get(f"/api/v1/orchestrator/runs/{rid}")
        assert r.status_code == 200 and mark not in r.text and f"dummy.user.{tag}" not in r.text
        d = r.json()
        assert d["trigger_redacted"] is True and d["trigger"]["redacted"] is True
        assert d["trigger"]["kind"] == "security_alert" and "entities" not in d["trigger"]
        assert d["title"] == d["event_class"]
        assert all(s["output"] is None and s["output_redacted"] for s in d["steps"])
        # operational metadata stays
        assert d["status"] and d["steps_total"] == len(d["steps"]) and d["events"]

        listing = await admin.get("/api/v1/orchestrator/runs", params={"page_size": 100})
        assert mark not in listing.text
        assert any(i["id"] == str(rid) and i["trigger_redacted"] for i in listing.json()["items"])
        decisions = await admin.get("/api/v1/orchestrator/decisions", params={"limit": 100})
        assert decisions.status_code == 200 and mark not in decisions.text

        # L2 holds alerts.read and investigation.read: full view
        d = (await l2.get(f"/api/v1/orchestrator/runs/{rid}")).json()
        assert d["trigger_redacted"] is False and d["title"].startswith(mark)
        assert d["trigger"]["entities"][0]["value"] == f"dummy.user.{tag}"
        triage = [s for s in d["steps"] if s["agent_key"] == "triage_analyst"]
        assert triage and all(mark in s["output"]["summary"] for s in triage)


async def test_investigation_output_needs_investigation_read(app) -> None:  # type: ignore[no-untyped-def]
    from vexora.ai_intelligence.orchestration import router as orch

    trig = {"kind": "security_alert", "title": "x"}
    perms = frozenset({"ai.read", "alerts.read"})
    assert orch._output_visible(trig, "triage_analyst", perms)
    assert not orch._output_visible(trig, "investigation_analyst", perms)
    assert orch._output_visible(trig, "investigation_analyst", perms | {"investigation.read"})
    # unknown agents and trigger kinds fail closed
    assert not orch._output_visible(trig, "new_agent", perms | {"investigation.read"})
    assert not orch._trigger_visible({"kind": "future_kind"}, perms)
    # scheduled operations carry no source data in the trigger
    sched = {"kind": "scheduled_operation", "operation": "threat_hunt", "title": "Daily hunt"}
    assert orch._trigger_visible(sched, frozenset({"ai.read"}))
