"""Scheduled AI tasks: scheduling, run-as-owner, notifications (mocked), API. Mock model only."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.copilot import tasks
from vexora.ai_intelligence.copilot.tasks import AgentTask, AgentTaskRun
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker


@pytest.fixture
def outbound(monkeypatch):  # type: ignore[no-untyped-def]
    """Capture notification requests instead of sending them."""
    sent: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(req)
        return httpx.Response(200, json={"ok": True})

    real = httpx.AsyncClient

    def client(*a, **kw):  # type: ignore[no-untyped-def]
        kw["transport"] = httpx.MockTransport(handler)
        return real(*a, **kw)

    monkeypatch.setattr(tasks.httpx, "AsyncClient", client)
    return sent


async def _cleanup(*ids: uuid.UUID) -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(AgentTask).where(AgentTask.id.in_(ids)))
        await db.commit()


async def test_api_create_hides_secrets_and_validates(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(mgr, await make_user("soc_manager"))
        await login(l1, await make_user("soc_analyst_l1"))
        body = {
            "name": "TEST hunt sweep",
            "prompt": "Hunt for lateral movement in the last 3 hours.",
            "mode": "hunt",
            "schedule_type": "interval",
            "interval_minutes": 180,
            "notify": {
                "telegram_chat_id": "-1001",
                "telegram_token": "123:TEST-ONLY-TOKEN",
                "webhook_url": "https://hooks.example.invalid/x",
            },
        }
        assert (await l1.post("/api/v1/copilot/tasks", json=body)).status_code == 403
        bad = await mgr.post("/api/v1/copilot/tasks", json=body | {"interval_minutes": 5})
        assert bad.status_code == 422
        cron_bad = await mgr.post(
            "/api/v1/copilot/tasks", json=body | {"schedule_type": "cron", "cron": "not a cron"}
        )
        assert cron_bad.status_code == 422
        http = await mgr.post(
            "/api/v1/copilot/tasks",
            json=body | {"notify": {"webhook_url": "http://plain.example.invalid/x"}},
        )
        assert http.status_code == 422
        r = await mgr.post("/api/v1/copilot/tasks", json=body)
        assert r.status_code == 201, r.text
        tid = r.json()["id"]
        try:
            raw = r.text
            assert "TEST-ONLY-TOKEN" not in raw and "hooks.example" not in raw
            assert r.json()["notify"] == {
                "telegram": True,
                "telegram_chat_id": "-1001",
                "webhook": True,
                "include_answer": False,
                "only_on": "always",
            }
            assert r.json()["next_run_at"]
            listing = (await l1.get("/api/v1/copilot/tasks")).json()
            assert any(x["id"] == tid for x in listing["tasks"]) and "TEST-ONLY-TOKEN" not in str(
                listing
            )
            async with get_sessionmaker()() as db:
                stored = await db.get(AgentTask, uuid.UUID(tid))
                assert "TEST-ONLY-TOKEN" not in json.dumps(stored.notify)
            q = await mgr.post(f"/api/v1/copilot/tasks/{tid}/run")
            assert q.json() == {"queued": True}
            again = await mgr.post(f"/api/v1/copilot/tasks/{tid}/run")
            runs = (await mgr.get(f"/api/v1/copilot/tasks/{tid}/runs")).json()
            assert runs[0]["status"] in ("queued", "skipped") and again.status_code == 202
            assert (await mgr.delete(f"/api/v1/copilot/tasks/{tid}")).status_code == 204
        finally:
            await _cleanup(uuid.UUID(tid))


async def test_tick_queues_once_and_runs_as_owner_then_notifies(active_provider, outbound) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    from vexora.core.security import crypto

    owner = await make_user("soc_manager")
    tid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            AgentTask(
                id=tid,
                name="TEST daily summary",
                prompt="Summarise the last 24 hours of alerts.",
                mode="investigate",
                schedule_type="interval",
                interval_minutes=60,
                timezone="UTC",
                enabled=True,
                owner_id=owner.id,
                next_run_at=utcnow() - timedelta(minutes=1),
                notify={
                    "telegram": {
                        "chat_id": "-1001",
                        "token_enc": crypto.encrypt("123:TEST-ONLY-TOKEN", purpose=tasks.PURPOSE),
                    },
                    "include_answer": False,
                },
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
        await db.commit()
    try:
        r1 = {
            "thought": "Overview.",
            "tool_calls": [{"tool": "alerts.overview", "value": "24", "reason": "context"}],
            "enough_evidence": True,
            "escalate": False,
        }
        ans = {
            "answer": "Quiet day: nothing needs action. SECRET-DETAIL",
            "evidence_ids": ["E1"],
            "confidence": "medium",
            "limitations": [],
            "follow_up_questions": [],
        }
        active_provider["fake"] = FakeProvider([r1, ans])
        async with get_sessionmaker()() as db:
            assert await tasks.tick(db) >= 1
            assert await tasks.tick(db) == 0  # not due again
            rid = await tasks.claim(db)
        assert rid is not None
        await tasks.execute(rid)
        async with get_sessionmaker()() as db:
            run = await db.get(AgentTaskRun, rid)
            assert run.status == "completed" and run.agent == "Investigator" and run.tools == 1
            assert run.summary.startswith("Quiet day") and run.conversation_id
            assert run.notified == {"telegram": "sent"}
            from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage

            conv = await db.get(CopilotConversation, run.conversation_id)
            assert conv.user_id == owner.id and conv.title.startswith("Scheduled · TEST daily")
            msgs = (
                await db.scalars(
                    select(CopilotMessage).where(CopilotMessage.conversation_id == conv.id)
                )
            ).all()
            assert {m.role for m in msgs} == {"user", "assistant"}
        assert len(outbound) == 1 and "/bot123:TEST-ONLY-TOKEN/sendMessage" in str(outbound[0].url)
        text = json.loads(outbound[0].content)["text"]
        assert "TEST daily summary" in text and "SECRET-DETAIL" not in text  # answer not sent
    finally:
        await _cleanup(tid)


async def test_owner_without_permission_is_skipped(outbound) -> None:  # type: ignore[no-untyped-def]
    owner = await make_user("viewer")
    tid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            AgentTask(
                id=tid,
                name="TEST no permission",
                prompt="Summarise the last day of alerts.",
                schedule_type="interval",
                interval_minutes=60,
                timezone="UTC",
                enabled=True,
                owner_id=owner.id,
                notify={},
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
        await db.flush()
        t = await db.get(AgentTask, tid)
        assert await tasks.enqueue(db, t, utcnow(), manual=True)
        await db.commit()
        rid = await tasks.claim(db)
    try:
        await tasks.execute(rid)
        async with get_sessionmaker()() as db:
            run = await db.get(AgentTaskRun, rid)
            assert run.status == "skipped" and "ai.execute" in run.reason
        assert outbound == []
    finally:
        await _cleanup(tid)


async def test_ai_usage_endpoint(app) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_manager"))
        u = (await c.get("/api/v1/ai/usage", params={"days": 7})).json()
        assert {
            "calls",
            "input_tokens",
            "output_tokens",
            "per_day",
            "per_task",
            "per_model",
        } <= set(u)
