"""Multi-provider routing and opt-in fallback at call time (fake providers, no billed calls)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import delete, select, update

from tests.conftest import SYSTEM
from tests.test_ai import FakeProvider
from vexora.ai_intelligence.llm import gateway, service
from vexora.ai_intelligence.llm.models import AIInvocation, AIProvider
from vexora.ai_intelligence.llm.providers import ProviderError
from vexora.ai_intelligence.llm.schemas import _Strict
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker


class Out(_Strict):
    verdict: str


@pytest.fixture
async def two(monkeypatch) -> Any:  # type: ignore[no-untyped-def]
    fakes: dict[str, FakeProvider] = {}
    monkeypatch.setattr(service, "build_provider", lambda p, **kw: fakes[p.name])
    names = [f"TEST route A {uuid.uuid4().hex[:6]}", f"TEST route B {uuid.uuid4().hex[:6]}"]
    ids = []
    async with get_sessionmaker()() as db:
        await db.execute(update(AIProvider).values(active=False, is_default=False))
        for i, n in enumerate(names):
            p = await service.create(
                db,
                SYSTEM,
                service.ProviderConfig(name=n, kind="anthropic", max_calls_per_hour=50),
                "test-only-key",
            )
            p.active, p.is_default, p.last_test_result = True, i == 0, {"ok": True, "checks": []}
            ids.append(p.id)
        await db.commit()
    yield {"names": names, "ids": ids, "fakes": fakes}
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == gateway.ROUTING_KEY))
        await db.execute(update(AIProvider).values(active=False, is_default=False))
        await db.commit()


async def _set(routes: dict[str, str], fallback: bool) -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == gateway.ROUTING_KEY))
        db.add(
            SystemSetting(key=gateway.ROUTING_KEY, value={"routes": routes, "fallback": fallback})
        )
        await db.commit()


async def _used(inv_id: uuid.UUID) -> uuid.UUID | None:
    async with get_sessionmaker()() as db:
        return await db.scalar(select(AIInvocation.provider_id).where(AIInvocation.id == inv_id))


def test_task_groups() -> None:
    assert gateway.task_group("alert_triage") == "triage"
    assert gateway.task_group("copilot_agent_round") == "copilot"
    assert gateway.task_group("detection_draft") == "detection"
    assert gateway.task_group("investigation_analysis") == "investigation"
    assert gateway.task_group("skill_summary") == "skills"


async def test_routing_default_and_fallback(two) -> None:  # type: ignore[no-untyped-def]
    a, b = two["names"]
    ok = {"verdict": "benign"}
    two["fakes"].update({a: FakeProvider([ok, ok]), b: FakeProvider([ok])})
    kw = dict(output_model=Out, system="s", instructions="i", evidence={"x": 1})
    r = await gateway.generate(task="copilot_plan", **kw)  # not routed -> default (A)
    assert await _used(r.invocation_id) == two["ids"][0]
    await _set({"triage": str(two["ids"][1])}, fallback=False)
    r = await gateway.generate(task="alert_triage", **kw)  # routed -> B
    assert await _used(r.invocation_id) == two["ids"][1] and r.provider_name == b

    # B fails: without fallback the call fails; with fallback A answers
    two["fakes"].update(
        {b: FakeProvider([ProviderError("down"), ProviderError("down")]), a: FakeProvider([ok])}
    )
    with pytest.raises(gateway.LLMCallFailed):
        await gateway.generate(task="alert_triage", **kw)
    two["fakes"].update({b: FakeProvider([ProviderError("down")])})
    await _set({"triage": str(two["ids"][1])}, fallback=True)
    r = await gateway.generate(task="alert_triage", **kw)
    assert r.provider_name == a
