"""Notifications: channel validation and edit lock, per-channel rules, queue delivery, hooks."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import SYSTEM, login, make_user
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.notify import service
from vexora.integrations.notify.models import NotificationChannel, NotificationDelivery

SLACK = "https://hooks.slack.com/services/T000TEST/B000TEST/testonlywebhooksecretvalue"
DISCORD = "https://discord.com/api/webhooks/123456789012/test-only-webhook-token-value-abc"


async def _reset() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(NotificationChannel))
        await db.execute(delete(SystemSetting).where(SystemSetting.key == service.SETTINGS_KEY))
        await db.commit()


class Hooks:
    def __init__(self, status: int = 204) -> None:
        self.status = status
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.posts.append((str(req.url), json.loads(req.content)))
        return httpx.Response(self.status)


async def test_channel_api_validates_hosts_hides_secrets_and_locks_edits(app) -> None:  # type: ignore[no-untyped-def]
    await _reset()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(adm, await make_user("super_admin"))
        await login(l1, await make_user("soc_analyst_l1"))
        base = {"kind": "slack", "name": "test-slack", "rules": {"min_severity": "critical"}}
        r = await l1.post("/api/v1/notifications/channels", json={**base, "secret": SLACK})
        assert r.status_code == 403
        for bad in (
            "https://evil.example/services/x",
            "http://hooks.slack.com/services/abc/def/ghijklmnopqrstuvwx",
        ):
            r = await adm.post("/api/v1/notifications/channels", json={**base, "secret": bad})
            assert r.status_code == 422, bad  # only the vendor's own HTTPS webhook host
        r = await adm.post("/api/v1/notifications/channels", json={**base, "secret": SLACK})
        assert r.status_code == 201, r.text
        ch = r.json()
        assert ch["has_secret"] and SLACK not in r.text
        assert ch["rules"] == {"events": sorted(service.EVENTS), "min_severity": "critical"}
        listing = await adm.get("/api/v1/notifications")
        assert SLACK not in listing.text and listing.json()["channels"][0]["name"] == "test-slack"
        async with get_sessionmaker()() as db:  # stored encrypted
            row = await db.get(NotificationChannel, __import__("uuid").UUID(ch["id"]))
            assert row is not None and SLACK not in (row.secret_enc or "")
        url = f"/api/v1/notifications/channels/{ch['id']}"
        r = await adm.patch(url, json={"rules": {"min_severity": "high"}})
        assert r.status_code == 422 and r.json()["error"]["code"] == "confirm_name_required"
        r = await adm.patch(
            url, json={"rules": {"min_severity": "high"}, "confirm_name": "test-slack"}
        )
        assert r.status_code == 200 and r.json()["rules"]["min_severity"] == "high"
        r = await adm.patch(url, json={"enabled": False})  # pausing needs no confirmation
        assert r.status_code == 200 and r.json()["enabled"] is False
        r = await adm.post(
            "/api/v1/notifications/channels",
            json={
                "kind": "email",
                "name": "test-mail",
                "config": {
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 21,
                    "from_address": "soc@example.com",
                    "to": "a@example.com",
                },
            },
        )
        assert r.status_code == 422  # plaintext-only ports are refused
        assert (await adm.delete(url)).status_code == 422
        assert (await adm.delete(url, params={"confirm_name": "test-slack"})).status_code == 204
    await _reset()


async def test_rules_select_channels_and_the_queue_retries(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    await _reset()
    async with get_sessionmaker()() as db:
        db.add(
            SystemSetting(
                key=service.SETTINGS_KEY, value={"public_url": "https://vexora.example.test"}
            )
        )
        for name, kind, secret, rules in (
            ("test-slack", "slack", SLACK, {"min_severity": "high"}),
            (
                "test-discord",
                "discord",
                DISCORD,
                {"events": ["incident_opened"], "min_severity": "critical"},
            ),
        ):
            db.add(
                NotificationChannel(
                    kind=kind,
                    name=name,
                    config={},
                    rules=rules,
                    secret_enc=service.crypto.encrypt(secret, purpose=service.PURPOSE),
                )
            )
        await db.commit()
        n = await service.emit(
            db,
            "case_verdict",
            title="INV-0001 TEST brute force",
            severity="high",
            path="/investigations/x",
            facts=[("Verdict by", "AI")],
            analysis={
                "verdict": "true_positive",
                "confidence": "high",
                "verdict_rationale": "TEST A1 then A4.",
                "summary": "TEST summary",
                "findings": [{"description": "TEST finding"}],
                "recommended_next_steps": ["TEST step"],
            },
        )
        assert n == 1  # discord only takes critical incidents
        assert (
            await service.emit(db, "case_verdict", title="x", severity="medium", path="/", facts=[])
            == 0
        )  # below every channel's threshold
        await db.commit()

    hooks = Hooks(status=500)
    monkeypatch.setattr(service, "_transport", httpx.MockTransport(hooks.handler))
    async with get_sessionmaker()() as db:
        assert await service.deliver(db) == 1
        d = await db.scalar(select(NotificationDelivery))
        assert d is not None and d.status == "pending" and d.attempts == 1 and d.error == "HTTP 500"
        assert d.next_attempt_at > utcnow()  # backoff
        assert await service.deliver(db) == 0  # not due yet
        d.next_attempt_at = utcnow() - timedelta(seconds=1)
        await db.commit()
    hooks.status = 200
    async with get_sessionmaker()() as db:
        assert await service.deliver(db) == 1
        d = await db.scalar(select(NotificationDelivery))
        assert d is not None and d.status == "sent" and d.sent_at is not None
    url, body = hooks.posts[-1]
    assert url == SLACK
    text = json.dumps(body)
    for part in (
        "True positive",
        "TEST A1 then A4.",
        "TEST finding",
        "TEST step",
        "https://vexora.example.test/investigations/x",
    ):
        assert part in text, part
    await _reset()


async def test_incident_hook_and_telegram_case_command() -> None:
    from vexora.ai_intelligence.telegram.service import _case
    from vexora.soc_operations.incidents import service as incidents

    await _reset()
    async with get_sessionmaker()() as db:
        db.add(
            NotificationChannel(
                kind="telegram",
                name="test-tg",
                config={"chat_ids": ["-1001"]},
                rules={"events": ["incident_opened"], "min_severity": "critical"},
            )
        )
        await db.commit()
        inc = await incidents.create(
            db,
            SYSTEM,
            title="TEST ransomware on file server",
            summary="TEST summary",
            severity="critical",
            priority=None,
            category="other",
            investigation_ids=[],
            alert_ids=[],
        )
        d = await db.scalar(
            select(NotificationDelivery).where(NotificationDelivery.event == "incident_opened")
        )
        assert d is not None and d.payload["title"].endswith("TEST ransomware on file server")
        assert d.payload["summary"] == "TEST summary"
        assert inc.id

    from tests.test_ai import make_run_with_alerts
    from tests.test_cases import REPORT, _case_of
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.investigations import auto_case

    run_id, _ = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        aid = await db.scalar(select(Alert.id).where(Alert.orchestration_run_id == run_id))
        await auto_case.from_run(
            db, run_id, "triage_analyst", {"assessment": "needs_investigation"}
        )
        report = {
            **REPORT,
            "verdict": "inconclusive",
            "verdict_rationale": "TEST need EDR data.",
            "recommended_next_steps": ["TEST pull EDR"],
        }
        await auto_case.from_run(db, run_id, "investigation_analyst", report)
    case = await _case_of(aid)
    assert case is not None
    async with get_sessionmaker()() as db:
        text = await _case(db, f"INV-{case.number:04d}")
        assert text.splitlines()[1].startswith(f"INV-{case.number:04d}")
        assert "AI verdict: Inconclusive" in text and "TEST need EDR data." in text
        assert "TEST pull EDR" in text
        assert (await _case(db, "INV-99999999")).endswith("not found.")
        assert (await _case(db, "")).startswith("Usage")
    await _reset()
