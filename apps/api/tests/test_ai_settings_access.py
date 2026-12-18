"""AI Settings (the AI team's configuration) is for Super Admin, Administrator and Security
Engineer only (``ai.settings``); SOC roles keep using the AI but cannot change it."""

from __future__ import annotations

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from vexora.ai_intelligence.copilot.models import CopilotAgentProfile
from vexora.core.rbac.registry import SYSTEM_ROLES
from vexora.db.session import get_sessionmaker

ALLOWED = {"super_admin", "administrator", "security_engineer"}


def test_only_admins_and_security_engineers_hold_ai_settings() -> None:
    holders = {r.key for r in SYSTEM_ROLES if "ai.settings" in r.permissions}
    assert holders == ALLOWED
    # changing the automation agents follows the same rule
    assert {r.key for r in SYSTEM_ROLES if "agents.manage" in r.permissions} == ALLOWED
    # authoring and enabling a custom skill stay with different people (four eyes)
    eng = next(r for r in SYSTEM_ROLES if r.key == "security_engineer")
    assert "skills.create" in eng.permissions and "skills.manage" not in eng.permissions


async def test_ai_team_configuration_by_role(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    body = {"enabled": False, "persona": None, "tools": None, "rounds": None}
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as eng,
            AsyncClient(transport=t, base_url="http://testserver") as mgr,
        ):
            await login(eng, await make_user("security_engineer"))
            await login(mgr, await make_user("soc_manager"))
            # the engineer can read and change the copilot agents and the automation agents
            assert (await eng.get("/api/v1/copilot/agents")).status_code == 200
            assert (await eng.put("/api/v1/copilot/agents/hunter", json=body)).status_code == 200
            r = await eng.patch("/api/v1/agents/threat_hunter", json={"timeout_seconds": 600})
            assert r.status_code == 200
            # a SOC Manager uses the AI but no longer changes its configuration
            assert (await mgr.put("/api/v1/copilot/agents/hunter", json=body)).status_code == 403
            assert (
                await mgr.patch("/api/v1/agents/threat_hunter", json={"enabled": False})
            ).status_code == 403
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(CopilotAgentProfile))
            await db.commit()
