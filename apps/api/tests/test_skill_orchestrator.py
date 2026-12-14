"""Orchestrator agents run assigned tool skills: limits, permissions, linking, audit, AI evidence.

No real SIEM or AI provider: AI calls go to the scripted FakeProvider of test_ai.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select, update

from tests.conftest import SYSTEM
from tests.test_ai import (  # noqa: F401  (fixture)
    TRIAGE_OK,
    FakeProvider,
    active_provider,
    ctx_for,
    make_run_with_alerts,
)
from tests.test_orchestration import drive, load
from vexora.ai_intelligence.orchestration import agents as ag
from vexora.ai_intelligence.orchestration import reasoning
from vexora.ai_intelligence.orchestration.models import OrchestrationEvent
from vexora.ai_intelligence.skills import auto, service
from vexora.ai_intelligence.skills.models import Skill, SkillRun
from vexora.core.audit.models import AuditLog
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert


def custom(key: str, name: str, steps: list[dict[str, Any]], perms: list[str]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "key": key,
        "name": name,
        "version": "1.0.0",
        "publisher": "Acme SOC",
        "description": "Test fixture skill for orchestrator runs.",
        "inputs": {"value": {"type": "indicator", "label": "Value"}},
        "permissions": perms,
        "steps": steps,
        "output": {"first": f"steps.{steps[0]['id']}"},
    }


async def assign(agents: dict[str, list[str]]) -> None:
    """Install/enable the given skills and assign them; every other skill is unassigned
    from orchestrator agents (instruction skills keep their agents)."""
    async with get_sessionmaker()() as db:
        await db.execute(
            update(Skill).where(Skill.source.in_(auto.TOOL_SKILL_SOURCES)).values(agents=[])
        )
        for key in agents:
            s = await db.scalar(select(Skill).where(Skill.skill_key == key))
            if s is None and key.startswith("vexora."):
                s = await service.install(db, SYSTEM, service.bundled(key), source="bundled")
            assert s is not None, key
            s.enabled, s.agents = True, agents[key]
        await db.commit()


async def runs_of(run_id: uuid.UUID) -> list[SkillRun]:
    async with get_sessionmaker()() as db:
        return list(
            (
                await db.scalars(
                    select(SkillRun)
                    .where(SkillRun.orchestration_run_id == run_id)
                    .order_by(SkillRun.started_at)
                )
            ).all()
        )


async def test_orchestrator_runs_assigned_skills_with_limits_and_links(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def no_ai(db: Any) -> bool:
        return False

    from vexora.ai_intelligence.llm import gateway

    monkeypatch.setattr(gateway, "llm_available", no_ai)
    await assign(
        {
            "vexora.account-review": ["triage_analyst"],
            "vexora.host-exposure": ["triage_analyst"],
            "vexora.ioc-triage": ["triage_analyst"],
            "vexora.siem-sweep": ["triage_analyst"],  # 4th: over the per-step limit
        }
    )
    try:
        run_id, ids = await make_run_with_alerts(n_related=0)
        await drive(run_id)
        run, steps = await load(run_id)
        triage = next(s for s in steps.values() if s.agent_key == "triage_analyst")
        assert triage.status == "succeeded"
        recorded = {r["skill"]: r for r in triage.output["skill_runs"]}
        assert {k for k, r in recorded.items() if r["status"] in ("succeeded", "partial")} == {
            "vexora.account-review",
            "vexora.host-exposure",
            "vexora.ioc-triage",
        }
        assert recorded["vexora.siem-sweep"]["error"] == "step limit reached"
        assert "output" not in recorded["vexora.ioc-triage"]  # step output keeps the summary

        rows = await runs_of(run_id)
        assert len(rows) == 3
        async with get_sessionmaker()() as db:
            alert = await db.get(Alert, ids[0])
            assert alert is not None
            entities = {(e["type"], e["value"]) for e in alert.entities}
        for r in rows:
            assert r.triggered_by == "orchestrator" and r.user_id is None
            assert r.orchestration_step_seq == triage.seq and r.origin_alert_id == ids[0]
        by_key = {r.skill_key: r for r in rows}
        assert ("ip", by_key["vexora.ioc-triage"].inputs["indicator"]) in entities
        assert ("host", by_key["vexora.host-exposure"].inputs["host"]) in entities
        assert ("user", by_key["vexora.account-review"].inputs["user"]) in entities
        # no billed AI calls from orchestrator skill runs: the optional AI step is skipped
        ioc_steps = {s["id"]: s for s in by_key["vexora.ioc-triage"].steps}
        assert ioc_steps["summary"]["status"] == "skipped"

        async with get_sessionmaker()() as db:
            ev = (
                await db.scalars(
                    select(OrchestrationEvent).where(
                        OrchestrationEvent.run_id == run_id, OrchestrationEvent.kind == "skills_run"
                    )
                )
            ).all()
            assert ev and ev[0].step_seq == triage.seq
            audited = (
                await db.scalars(
                    select(AuditLog).where(
                        AuditLog.action == "skill.run",
                        AuditLog.resource_id.in_([str(r.skill_id) for r in rows]),
                    )
                )
            ).all()
            assert any(
                a.details.get("orchestration_run_id") == str(run_id)
                and a.details.get("triggered_by") == "orchestrator"
                for a in audited
            )

        # a retry of the step reuses the runs instead of running them again
        again = await auto.for_step(
            run_id=run_id, step_seq=triage.seq, agent_key="triage_analyst", trigger=run.trigger
        )
        assert [r["reused"] for r in again if r.get("run_id")] == [True, True, True]
        assert len(await runs_of(run_id)) == 3
    finally:
        await assign({})


async def test_orchestrator_permission_set_refuses_siem_and_bounds_the_run(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def no_ai(db: Any) -> bool:
        return False

    from vexora.ai_intelligence.llm import gateway

    monkeypatch.setattr(gateway, "llm_available", no_ai)
    tag = uuid.uuid4().hex[:6]
    optional_siem = custom(
        f"acme.opt-siem-{tag}",
        "AAA optional SIEM",
        [
            {
                "id": "ti",
                "tool": "ti.lookup",
                "title": "TI",
                "with": {"value": "{{ inputs.value }}"},
            },
            {
                "id": "siem",
                "tool": "siem.find_value",
                "title": "SIEM",
                "optional": True,
                "with": {"value": "{{ inputs.value }}", "hours": 1},
            },
        ],
        ["threat_intel.read", "threat_hunting.execute"],
    )
    async with get_sessionmaker()() as db:
        await service.install(db, SYSTEM, optional_siem, source="custom")
        await db.commit()
    await assign(
        {
            optional_siem["key"]: ["investigation_analyst"],
            "vexora.siem-sweep": ["investigation_analyst"],
        }
    )
    try:
        run_id, _ = await make_run_with_alerts(n_related=0)
        res = await auto.for_step(
            run_id=run_id, step_seq=99, agent_key="investigation_analyst", trigger={}
        )
        by = {r["skill"]: r for r in res}
        # required SIEM step: the orchestrator never holds threat_hunting.execute
        assert by["vexora.siem-sweep"]["status"] == "refused"
        assert "siem.find_value" in by["vexora.siem-sweep"]["error"]
        # optional SIEM step: skipped and recorded, the rest of the skill runs
        r = by[optional_siem["key"]]
        assert r["status"] == "succeeded"
        siem = next(s for s in r["steps"] if s["id"] == "siem")
        assert siem["status"] == "skipped" and "not allowed" in siem["reason"]
        async with get_sessionmaker()() as db:
            refused = (
                await db.scalars(
                    select(AuditLog).where(
                        AuditLog.action == "skill.run", AuditLog.outcome == "failure"
                    )
                )
            ).all()
            assert any(a.details.get("orchestration_run_id") == str(run_id) for a in refused)

        # per-run limit: no further runs once MAX_PER_RUN is reached
        monkeypatch.setattr(auto, "MAX_PER_RUN", 1)
        await assign({"vexora.host-exposure": ["investigation_analyst"]})
        res = await auto.for_step(
            run_id=run_id, step_seq=100, agent_key="investigation_analyst", trigger={}
        )
        assert res == [
            {"skill": "vexora.host-exposure", "status": "skipped", "error": "run limit reached"}
        ]
        # no alert entity fits: recorded, not run
        res = await auto.for_step(
            run_id=uuid.uuid4(), step_seq=1, agent_key="investigation_analyst", trigger={}
        )
        assert res[0]["status"] == "skipped" and "no alert entity" in res[0]["error"]
    finally:
        await assign({})


def test_bind_inputs_maps_entity_types() -> None:
    from vexora.ai_intelligence.skills.bundled import BUNDLED

    m = {x["key"]: x for x in BUNDLED}
    ents = [
        {"type": "user", "value": "alice"},
        {"type": "host", "value": "web-01"},
        {"type": "domain", "value": "evil.example"},
    ]
    assert auto.bind_inputs(m["vexora.ioc-triage"], ents) == {"indicator": "evil.example"}
    assert auto.bind_inputs(m["vexora.host-exposure"], ents) == {"host": "web-01"}
    assert auto.bind_inputs(m["vexora.account-review"], ents) == {"user": "alice"}
    assert auto.bind_inputs(m["vexora.host-exposure"], ents[:1]) is None
    assert "siem.find_value" not in auto.ORCHESTRATOR_TOOLS
    assert "sandbox.python" not in auto.ORCHESTRATOR_TOOLS
    assert "threat_hunting.execute" not in auto.ORCHESTRATOR_PERMISSIONS
    assert "ai.execute" not in auto.ORCHESTRATOR_PERMISSIONS


async def test_triage_model_sees_skill_results(active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    run_id, _ = await make_run_with_alerts()
    fake = FakeProvider([TRIAGE_OK])
    active_provider["fake"] = fake
    async with get_sessionmaker()() as db:
        await ag.refresh_dependencies(db)
    ctx = ctx_for("triage_analyst", run_id, "alert_triage")
    ctx.skill_results = [
        {
            "skill": "vexora.ioc-triage",
            "name": "Indicator triage",
            "status": "succeeded",
            "inputs": {"indicator": "203.0.113.77"},
            "output": {"intel": {"matched": True, "value": "203.0.113.77"}},
            "steps": [{"id": "ti", "status": "ok"}],
        },
        {"skill": "vexora.siem-sweep", "status": "refused", "error": "not allowed"},
    ]
    out = await reasoning.triage_handler(ctx)
    assert out["ai_used"] is True
    prompt = fake.calls[0]["messages"][0]["content"]
    assert "skill_results" in prompt and "Indicator triage" in prompt
    assert "vexora.siem-sweep" not in prompt  # only runs that produced something
    # values from skill outputs are pseudonymised like alert entities
    assert "203.0.113.77" not in prompt
