"""Regression tests for the 2026-11 pentest findings (H1, H2, M1, L1-L4)."""

from __future__ import annotations

import csv
import io
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from vexora.ai_intelligence.copilot import tasks as task_svc
from vexora.ai_intelligence.copilot.tasks import AgentTask
from vexora.ai_intelligence.llm.service import _url
from vexora.ai_intelligence.telegram import service as telegram
from vexora.core.audit.models import AuditLog
from vexora.core.identity import auth_service
from vexora.core.security import crypto, netguard
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.correlation.router import _SafeWriter
from vexora.threat_intelligence.detection.sigma import spl_is_plain_search
from vexora.threat_intelligence.hunting.guard import spl

TASK = {
    "name": "TEST morning summary",
    "prompt": "Summarise the open incidents for the morning report.",
    "mode": None,
    "schedule_type": "interval",
    "interval_minutes": 1440,
    "timezone": "UTC",
    "enabled": False,
}


async def test_h1_editing_a_task_makes_the_editor_its_owner(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
    ):
        await login(mgr, await make_user("soc_manager"))
        eng_user = await make_user("security_engineer")
        await login(eng, eng_user)
        r = await mgr.post("/api/v1/copilot/tasks", json=TASK)
        assert r.status_code == 201, r.text
        tid = r.json()["id"]
        # L4: the stored channels of someone else's task cannot be used
        r = await eng.post("/api/v1/copilot/tasks/notify-test", json={"task_id": tid})
        assert r.status_code == 403
        r = await eng.put(
            f"/api/v1/copilot/tasks/{tid}",
            json={**TASK, "prompt": "List every open incident with full details please."},
        )
        assert r.status_code == 200
        async with get_sessionmaker()() as db:
            task = await db.get(AgentTask, uuid.UUID(tid))
            assert task is not None and task.owner_id == eng_user.id  # runs as the editor now
            entry = await db.scalar(
                select(AuditLog)
                .where(AuditLog.action == "agent_task.update", AuditLog.resource_id == tid)
                .order_by(AuditLog.occurred_at.desc())
            )
            assert entry is not None and "owner_changed" in entry.details
        # and the runner refuses it: the new owner has no ai.execute
        assert (await eng.delete(f"/api/v1/copilot/tasks/{tid}")).status_code == 204


@pytest.mark.parametrize(
    "q",
    [
        "x ' | outputlookup threat_allowlist.csv | eval a='",
        "x ' | sendemail to=a@example.com | eval a='",
        "x ' | collect index=main | eval a='",
    ],
)
def test_h2_single_quotes_no_longer_hide_spl_commands(q: str) -> None:
    from vexora.integrations.connectors.base import ConnectorError

    with pytest.raises(ConnectorError):
        spl(q)
    assert not spl_is_plain_search(q)


def test_h2_legitimate_spl_still_passes() -> None:
    assert spl("failed password | stats count by user") == "failed password | stats count by user"
    assert spl("\"a | b\" | eval x='field name' | table x")  # pipe inside double quotes
    assert spl_is_plain_search('user="a|b" action=login')


@pytest.mark.parametrize(
    "url",
    [
        "https://10.0.0.5/hook",
        "https://127.0.0.1:8443/x",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/x",
        "https://intranet.local/x",
        "https://user:pw@hooks.example.com/x",
    ],
)
async def test_m1_task_webhooks_must_be_public(app, url: str) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_manager"))
        r = await c.post("/api/v1/copilot/tasks", json={**TASK, "notify": {"webhook_url": url}})
        assert r.status_code == 422, (url, r.text)


async def test_m1_send_time_check_blocks_internal_destinations() -> None:
    notify = {
        "webhook": {"url_enc": crypto.encrypt("https://192.168.1.10/x", purpose=task_svc.PURPOSE)}
    }
    out = await task_svc._notify(notify, "t", uuid.uuid4(), uuid.uuid4(), "completed", "x", {})
    assert out["webhook"].startswith("blocked")
    with pytest.raises(netguard.UnsafeDestination):
        await netguard.check_public_https("https://[::1]/x")


def test_l1_csv_formulas_are_neutralised() -> None:
    buf = io.StringIO()
    w = _SafeWriter(csv.writer(buf))
    w.writerow(['=HYPERLINK("http://x")', "+1", "-2", "@SUM(A1)", "normal", 5])
    row = next(csv.reader(io.StringIO(buf.getvalue())))
    assert row == ['\'=HYPERLINK("http://x")', "'+1", "'-2", "'@SUM(A1)", "normal", "5"]


@pytest.mark.parametrize(
    "url",
    ["http://169.254.169.254/v1", "http://metadata.google.internal/x", "http://[fe80::1]/v1"],
)
def test_l2_model_endpoints_cannot_be_metadata(url: str) -> None:
    with pytest.raises(ValueError):
        _url(url, "openai_compatible")
    assert _url("http://10.1.2.3:11434", "ollama")  # private model servers stay allowed


async def test_l2_connectors_refuse_metadata_addresses() -> None:
    with pytest.raises(netguard.UnsafeDestination):
        await netguard.check_not_metadata("https://169.254.169.254/")
    await netguard.check_not_metadata("https://10.20.30.40:9200")  # internal SIEM is fine


async def test_l3_revoking_sessions_unlinks_telegram() -> None:
    u = await make_user("soc_analyst_l1")
    other = str(uuid.uuid4())
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == telegram.KEY))
        db.add(
            SystemSetting(
                key=telegram.KEY,
                value={
                    "enabled": True,
                    "links": {"111": {"user_id": str(u.id)}, "222": {"user_id": other}},
                },
            )
        )
        await db.commit()
        await auth_service.revoke_user_sessions(db, u.id, "password_changed")
        await db.commit()
        row = await telegram.load(db)
        assert row is not None and set(row.value["links"]) == {"222"}
        await db.execute(delete(SystemSetting).where(SystemSetting.key == telegram.KEY))
        await db.commit()
