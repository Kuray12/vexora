"""Default agent skills: curated skills installed and assigned once, admin changes respected."""

from __future__ import annotations

from sqlalchemy import delete, select

from vexora.ai_intelligence.skills import community
from vexora.ai_intelligence.skills.models import Skill
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker


async def test_seed_installs_assigns_once_and_respects_changes() -> None:
    keys = [e["key"] for e in community.catalog() if e.get("default")]
    optional = [e["key"] for e in community.catalog() if not e.get("default")]
    assert any(k.startswith("community.vexora.") for k in keys) and len(keys) == 22
    assert all(e.get("copilot_agents") for e in community.catalog()) and len(optional) >= 50
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == community.SEED_KEY))
        await db.execute(delete(Skill).where(Skill.skill_key.in_(keys + optional)))
        await db.commit()
        first = await community.seed_defaults(db)
        assert first["installed"] == len(keys)
        assert not (await db.scalars(select(Skill).where(Skill.skill_key.in_(optional)))).all()
        rows = {
            s.skill_key: s
            for s in (await db.scalars(select(Skill).where(Skill.skill_key.in_(keys)))).all()
        }
        cont = rows["community.vexora.containment-decision"]
        assert cont.enabled and "copilot.responder" in cont.agents and "copilot" not in cont.agents
        assert cont.publisher == "VEXORA (Clarus-IT)"
        per_agent = {
            a: sum(1 for s in rows.values() if f"copilot.{a}" in s.agents)
            for a in ("triage", "investigator", "responder", "intel", "hunter")
        }
        assert all(n >= 3 for n in per_agent.values()), per_agent
        # an administrator changes things: they must survive the next upgrade
        cont.enabled = False
        cont.agents = ["copilot.hunter"]
        await db.delete(rows["briiirussell.threat-hunting".join(["community.", ""])])
        await db.commit()
        again = await community.seed_defaults(db)
        assert again == {"installed": 0, "assigned": 0, "skipped": len(keys)}
        cont = await db.scalar(
            select(Skill).where(Skill.skill_key == "community.vexora.containment-decision")
        )
        assert cont.enabled is False and cont.agents == ["copilot.hunter"]
        assert (
            await db.scalar(
                select(Skill).where(Skill.skill_key == "community.briiirussell.threat-hunting")
            )
            is None
        )
