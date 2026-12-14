"""Curated community SKILL.md catalogue and agents using enabled skills (mock model only)."""

from __future__ import annotations

import uuid
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import SYSTEM, login, make_user
from tests.test_ai import FakeProvider, active_provider, ctx_for, make_run_with_alerts  # noqa: F401
from vexora.ai_intelligence.orchestration import agents as ag
from vexora.ai_intelligence.orchestration import reasoning
from vexora.ai_intelligence.skills import community, guidance
from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.models import Skill
from vexora.db.session import get_sessionmaker


def test_catalogue_is_pinned_licensed_and_reviewed() -> None:
    cat = community.catalog()
    assert len(cat) == 74  # 22 default (17 community + 5 VEXORA) + 52 optional (marketplace)
    assert sum(1 for e in cat if e.get("default")) == 22
    assert all(e.get("category") for e in cat)
    roles = {r for e in cat for r in e["roles"]}
    assert roles >= {
        "soc_l1",
        "soc_l2",
        "soc_l3",
        "threat_hunter",
        "malware_analyst",
        "reporting",
        "threat_intel",
        "detection",
    }
    for e in cat:
        own = e["repo"].startswith("Clarus-IT/")
        if own:
            assert e["license"].startswith("Proprietary") and e["commit"] == "bundled"
        else:
            assert e["license"].startswith(("MIT", "Apache-2.0")) and len(e["commit"]) == 40
        assert community.license_text(e)
        m = community.manifest(e)
        assert mf.review(m)["ok"], (e["key"], mf.review(m)["errors"])
        if not own:
            assert m["provenance"]["source_url"].startswith("https://github.com/")
        assert (
            "If the skill asks for its own output format" in m["steps"][-1]["with"]["instructions"]
        )


async def _cleanup() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(Skill).where(Skill.source == "community"))
        await db.commit()


async def test_install_assign_and_guidance_selection(app) -> None:  # type: ignore[no-untyped-def]
    await _cleanup()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(adm, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        cat = {c["key"]: c for c in (await l2.get("/api/v1/skills/catalog")).json()}
        cls = cat["community.jaskaranhundal.incident-classification"]
        assert (
            cls["source"] == "community"
            and cls["roles"] == ["SOC L1"]
            and cls["license"].startswith("MIT")
        )
        s = (
            await adm.post(
                "/api/v1/skills/catalog/community.jaskaranhundal.incident-classification/install",
                json={"accept_permissions": True},
            )
        ).json()
        assert (
            s["enabled"]
            and s["agents"] == ["triage_analyst", "copilot.triage"]
            and s["instruction"]
        )
        auth_skill = (
            await adm.post(
                "/api/v1/skills/catalog/community.meltedinhex.hunting-anomalous-authentication-patterns/install",
                json={"accept_permissions": True},
            )
        ).json()
        assert auth_skill["agents"] == [
            "investigation_analyst",
            "threat_hunter",
            "copilot.investigator",
            "copilot.hunter",
        ]
        agents = {a["key"]: a for a in (await l2.get("/api/v1/skills/agents")).json()}
        assert (
            agents["triage_analyst"]["uses_skills_now"]
            and not agents["malware_analyst"]["uses_skills_now"]
        )
        r = await adm.put(
            f"/api/v1/skills/{s['id']}/agents", json={"agents": ["triage_analyst", "nope"]}
        )
        assert r.status_code == 422
        r = await adm.put(
            f"/api/v1/skills/{s['id']}/agents",
            json={"agents": ["triage_analyst", "investigation_analyst"]},
        )
        assert r.json()["agents"] == ["investigation_analyst", "triage_analyst"]
        assert (
            await l2.put(f"/api/v1/skills/{s['id']}/agents", json={"agents": []})
        ).status_code == 403
        bundled = (
            await adm.post(
                "/api/v1/skills/catalog/vexora.ioc-triage/install",
                json={"accept_permissions": True},
            )
        ).json()
        # tool skills: orchestrator agents may run them, the copilot may not
        assert (
            await adm.put(f"/api/v1/skills/{bundled['id']}/agents", json={"agents": ["copilot"]})
        ).status_code == 422
        r = await adm.put(
            f"/api/v1/skills/{bundled['id']}/agents", json={"agents": ["triage_analyst"]}
        )
        assert r.status_code == 200 and r.json()["orchestrator"]["runnable"]
        assert (
            await adm.put(f"/api/v1/skills/{bundled['id']}/agents", json={"agents": []})
        ).status_code == 200

    async with get_sessionmaker()() as db:
        text, used = await guidance.for_agent(db, "investigation_analyst", "authentication")
        assert {u["key"] for u in used} == {
            "community.jaskaranhundal.incident-classification",
            "community.meltedinhex.hunting-anomalous-authentication-patterns",
        }
        assert used[0]["key"].endswith(
            "hunting-anomalous-authentication-patterns"
        )  # matching category first
        assert "Severity Classification Matrix" in text and "only analyse and recommend" in text
        _, used = await guidance.for_agent(db, "investigation_analyst", "malware")
        assert [u["key"] for u in used] == [
            "community.jaskaranhundal.incident-classification"
        ]  # auth-only skill skipped
        assert await guidance.for_agent(db, "reporting_analyst") == ("", [])
    await _cleanup()


async def test_investigation_agent_receives_skill_methodology(active_provider, monkeypatch) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    from vexora.ai_intelligence.skills import service

    await _cleanup()
    run_id, _ = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        e = community.entry("community.jaskaranhundal.threat-intelligence")
        await service.install(
            db,
            SYSTEM,
            community.manifest(e),
            source="community",
        )
        await db.commit()
        await ag.refresh_dependencies(db)
    ag._STATE["telemetry"] = True  # as in test_ai: the run's alerts are the telemetry
    report: dict[str, Any] = {
        "assessment": "suspicious_activity",
        "confidence": "medium",
        "verdict": "inconclusive",
        "verdict_rationale": "TEST fixture rationale [A1].",
        "summary": "Auth failures then success.",
        "timeline": [{"time": "t", "evidence_id": "A1", "description": "success"}],
        "findings": [
            {"statement": "Success after failures", "evidence_ids": ["A1"], "label": "correlated"}
        ],
        "hypotheses": [],
        "suggested_mitre_techniques": ["T1110"],
        "missing_evidence": [],
        "recommended_next_steps": ["Confirm with the account owner"],
    }
    active_provider["fake"] = FakeProvider([report])
    out = await reasoning.investigation_handler(
        ctx_for("investigation_analyst", run_id, "investigate_alert")
    )
    prompt = active_provider["fake"].calls[0]["messages"][0]["content"]
    assert '<skill name="threat-intelligence"' in prompt and "IOC Taxonomy" in prompt
    assert out["skills_applied"][0]["key"] == "community.jaskaranhundal.threat-intelligence"
    await _cleanup()
    _ = uuid
