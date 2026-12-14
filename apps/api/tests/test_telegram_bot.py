"""Telegram bot: linking, read-only commands with the user's permissions, no double answers."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from vexora.ai_intelligence.telegram import service
from vexora.core.security import crypto
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker

TOKEN = "123456:TEST-ONLY-telegram-token-value"


class FakeTelegram:
    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []
        self.sent: list[tuple[str, str]] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.url.path.startswith(f"/bot{TOKEN}/")
        method = req.url.path.rsplit("/", 1)[1]
        body = json.loads(req.content)
        if method == "getUpdates":
            res = [u for u in self.updates if u["update_id"] >= body["offset"]]
            return httpx.Response(200, json={"ok": True, "result": res})
        if method == "sendMessage":
            self.sent.append((str(body["chat_id"]), body["text"]))
            return httpx.Response(200, json={"ok": True, "result": {}})
        return httpx.Response(404, json={"ok": False, "description": "nope"})

    def say(self, chat: int, text: str, kind: str = "private") -> None:
        n = len(self.updates) + 1000
        self.updates.append(
            {
                "update_id": n,
                "message": {
                    "chat": {"id": chat, "type": kind},
                    "text": text,
                    "from": {"username": "tester"},
                },
            }
        )


async def _reset() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == service.KEY))
        await db.commit()


async def test_link_and_read_only_commands(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    await _reset()
    service._recent.clear()
    fake = FakeTelegram()
    tr = httpx.MockTransport(fake.handler)

    async def fake_call(token: str, method: str, payload: dict[str, Any], **kw: Any) -> Any:
        assert token == TOKEN and method == "getMe"
        return {"ok": True, "result": {"username": "vexora_test_bot"}}

    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as adm,
            AsyncClient(transport=t, base_url="http://testserver") as l1,
        ):
            await login(adm, await make_user("super_admin"))
            await login(l1, await make_user("soc_analyst_l1"))
            assert (await l1.put("/api/v1/telegram-bot", json={"enabled": True})).status_code == 403
            assert (await l1.post("/api/v1/telegram-bot/link-code")).status_code == 422  # off
            monkeypatch.setattr(service, "call", fake_call)
            r = await adm.put("/api/v1/telegram-bot", json={"enabled": True, "token": TOKEN})
            assert r.json() == {"enabled": True, "bot_username": "vexora_test_bot"}
            monkeypatch.undo()
            async with get_sessionmaker()() as db:
                row = await service.load(db)
                assert TOKEN not in json.dumps(row.value)  # stored encrypted
                assert crypto.decrypt(row.value["token_enc"], purpose=service.PURPOSE) == TOKEN
            code = (await l1.post("/api/v1/telegram-bot/link-code")).json()["code"]

            fake.say(-100, "/status", kind="group")  # groups are ignored
            fake.say(42, "/status")  # not linked yet
            fake.say(42, "/link WRONGCODE")
            fake.say(42, f"/link {code.lower()}")
            fake.say(42, "/status")
            fake.say(42, "/alerts")
            fake.say(42, "/approve everything")
            async with get_sessionmaker()() as db:
                assert await service.tick(db, transport=tr) == 7
            texts = [m for c, m in fake.sent]
            assert all(c == "42" for c, _ in fake.sent)  # nothing sent to the group
            assert "not linked" in texts[0] and "invalid or expired" in texts[1]
            assert texts[2].startswith("Linked.")
            assert texts[3].startswith("Last 24 h:") and "Open incidents:" in texts[3]
            assert texts[4].startswith(("No unresolved", "[CRITICAL]", "[HIGH]"))
            assert texts[5].startswith("Unknown command.")
            async with get_sessionmaker()() as db:  # same updates again: offset prevents replies
                assert await service.tick(db, transport=tr) == 0
            assert len(fake.sent) == 6
            fake.say(43, f"/link {code}")  # a used code does not link a second chat
            async with get_sessionmaker()() as db:
                await service.tick(db, transport=tr)
            assert "invalid or expired" in fake.sent[-1][1]
            mine = (await l1.get("/api/v1/telegram-bot")).json()["links"]
            assert len(mine) == 1 and mine[0]["mine"] and mine[0]["chat"] == "…42"
            assert (await l1.delete("/api/v1/telegram-bot/links/…42")).status_code == 204
            fake.say(42, "/status")
            async with get_sessionmaker()() as db:
                await service.tick(db, transport=tr)
            assert "not linked" in fake.sent[-1][1]
    finally:
        await _reset()


@pytest.mark.parametrize("perm", ["alerts.read", "incidents.read"])
async def test_commands_respect_permissions(perm: str, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    await _reset()
    service._recent.clear()
    fake = FakeTelegram()
    user = await make_user("soc_analyst_l1")

    async def perms(db: Any, uid: Any) -> frozenset[str]:
        return frozenset({"alerts.read", "incidents.read"} - {perm})

    monkeypatch.setattr("vexora.core.rbac.service.effective_permissions", perms)
    async with get_sessionmaker()() as db:
        db.add(
            SystemSetting(
                key=service.KEY,
                value={
                    "enabled": True,
                    "token_enc": crypto.encrypt(TOKEN, purpose=service.PURPOSE),
                    "links": {"7": {"user_id": str(user.id)}},
                },
            )
        )
        await db.commit()
    try:
        fake.say(7, "/status" if perm == "alerts.read" else "/incidents")
        async with get_sessionmaker()() as db:
            await service.tick(db, transport=httpx.MockTransport(fake.handler))
        assert fake.sent[-1][1] == f"You lack {perm}."
    finally:
        await _reset()
