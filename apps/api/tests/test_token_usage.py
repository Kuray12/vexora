"""Token usage monitoring: per-user attribution, 'my usage' filter, prompt-cache figures."""

from __future__ import annotations

import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.llm.attribution import acting_for, current_user
from vexora.ai_intelligence.llm.models import AIInvocation
from vexora.ai_intelligence.llm.providers import Completion
from vexora.ai_intelligence.llm.schemas import TriageAssessment
from vexora.db.session import get_sessionmaker

OK = {
    "verdict": "likely_benign",
    "needs_investigation": False,
    "confidence": "low",
    "summary": "Fine.",
    "findings": [],
    "false_positive_considerations": [],
    "missing_evidence": [],
    "recommended_next_steps": [],
}


class CachingProvider(FakeProvider):
    """Reports prompt-cache usage the way the Anthropic provider does."""

    async def complete_json(self, **kw):  # type: ignore[no-untyped-def]
        c = await super().complete_json(**kw)
        return Completion(c.text, "fake-model", 1000, 50, cached_tokens=800, cache_write_tokens=0)


async def test_calls_are_attributed_and_filtered(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    me = await make_user("super_admin")
    other = await make_user("soc_analyst_l2")
    task = f"test_usage_{uuid.uuid4().hex[:6]}"
    active_provider["fake"] = CachingProvider([OK, OK, OK])
    try:
        for uid in (me.id, other.id, None):  # the last one is automation
            acting_for(uid)
            await gateway.generate(
                task=task, output_model=TriageAssessment, system="s", instructions="i", evidence={}
            )
        acting_for(None)
        async with get_sessionmaker()() as db:
            rows = (await db.scalars(select(AIInvocation).where(AIInvocation.task == task))).all()
        assert sorted(str(r.user_id) for r in rows) == sorted([str(me.id), str(other.id), "None"])
        assert all(r.cached_tokens == 800 and r.input_tokens == 1000 for r in rows)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
            await login(c, me)
            everyone = (await c.get("/api/v1/ai/usage", params={"range": "24h"})).json()
            mine = (await c.get("/api/v1/ai/usage", params={"range": "24h", "mine": True})).json()
            assert current_user.get() is None  # the request did not leak into this test's context
        assert mine["mine"] is True and mine["calls"] < everyone["calls"]
        assert mine["calls"] >= 1 and mine["input_tokens"] >= 1000
        assert mine["cache"]["read_tokens"] >= 800 and 0 < mine["cache"]["hit_rate"] <= 1
        assert mine["cache"]["hit_rate_calls"] is not None and mine["per_user"] == []
        assert everyone["bucket"] == "hour" and everyone["hours"] == 24
        prov = rows[0].provider_name
        m = next(x for x in everyone["per_model"] if x["provider"] == prov)
        assert m["strategy"].startswith("explicit") and m["hits"] >= 3 and m["cached"] >= 2400
        users = {u["user"]: u for u in everyone["per_user"]}
        assert "automation" in users and me.email in users
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(AIInvocation).where(AIInvocation.task == task))
            await db.commit()
