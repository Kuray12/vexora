"""Regression tests: account (password-reset) mail is not controlled by integrations.*.

F01 (account-mail-channel-controlled-by-integrations-permission) and the SMTP variant of F05
(stored SMTP password follows a changed server).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from vexora.api.context import Actor
from vexora.core.settings import service as settings_service
from vexora.db.session import get_sessionmaker
from vexora.integrations.notify import service as notify
from vexora.integrations.notify.models import NotificationChannel

SYSTEM = Actor.system("test")


def _email_body(name: str, host: str = "smtp.example.test") -> dict[str, Any]:
    return {
        "kind": "email",
        "name": name,
        "enabled": True,
        "config": {
            "smtp_host": host,
            "smtp_port": 587,
            "from_address": "soc@example.test",
            "to": "team@example.test",
            "username": "soc",
        },
        "secret": "smtp-password",
        "rules": {},
    }


async def _pin(cid: str | None) -> None:
    async with get_sessionmaker()() as db:
        await settings_service.update(
            db,
            SYSTEM,
            settings_service.SettingsPatch(
                security=settings_service.SecurityPatch(account_mail_channel_id=cid or "")
            ),
        )


@pytest.fixture
async def clients(app) -> AsyncIterator[tuple[AsyncClient, AsyncClient]]:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as sup,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
    ):
        await login(sup, await make_user("super_admin"))
        await login(eng, await make_user("security_engineer"))
        yield sup, eng
    await _pin(None)
    async with get_sessionmaker()() as db:
        await db.execute(delete(NotificationChannel).where(NotificationChannel.name.like("fx-%")))
        await db.commit()


async def test_account_mail_uses_only_the_pinned_channel(
    clients: tuple[AsyncClient, AsyncClient],
) -> None:
    sup, eng = clients
    tag = uuid.uuid4().hex[:6]
    good = await sup.post("/api/v1/notifications/channels", json=_email_body(f"fx-m-{tag}"))
    assert good.status_code == 201, good.text
    # An integrations.create holder adds a channel that sorts first: never used for reset mail.
    evil = await eng.post(
        "/api/v1/notifications/channels",
        json=_email_body(f"fx-000-{tag}", host="mail.attacker.example"),
    )
    assert evil.status_code == 201, evil.text
    async with get_sessionmaker()() as db:
        assert await notify.account_mail_channel(db) is None  # nothing pinned: not configured

    # Pinning is a platform setting (settings.manage).
    r = await eng.patch(
        "/api/v1/settings", json={"security": {"account_mail_channel_id": evil.json()["id"]}}
    )
    assert r.status_code == 403
    r = await sup.patch(
        "/api/v1/settings", json={"security": {"account_mail_channel_id": good.json()["id"]}}
    )
    assert r.status_code == 200, r.text
    assert r.json()["security"]["account_mail_channel_id"] == good.json()["id"]
    async with get_sessionmaker()() as db:
        ch = await notify.account_mail_channel(db)
        assert ch is not None and str(ch.id) == good.json()["id"]

    # Only e-mail channels can be pinned.
    r = await sup.patch(
        "/api/v1/settings", json={"security": {"account_mail_channel_id": str(uuid.uuid4())}}
    )
    assert r.status_code == 422

    # The pinned channel's server cannot be changed with integrations.update alone.
    cid, name = good.json()["id"], good.json()["name"]
    r = await eng.patch(
        f"/api/v1/notifications/channels/{cid}",
        json={
            "config": {**_email_body(name)["config"], "smtp_host": "mail.attacker.example"},
            "secret": "attacker-pass",
            "confirm_name": name,
        },
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "account_mail_channel"
    # A disabled pinned channel means account mail is not configured.
    r = await eng.patch(f"/api/v1/notifications/channels/{cid}", json={"enabled": False})
    assert r.status_code == 200
    async with get_sessionmaker()() as db:
        assert await notify.account_mail_channel(db) is None


async def test_public_url_needs_settings_manage(
    clients: tuple[AsyncClient, AsyncClient],
) -> None:
    sup, eng = clients
    async with get_sessionmaker()() as db:
        before = (await notify.settings(db))["public_url"]
    r = await eng.put(
        "/api/v1/notifications/settings", json={"public_url": "https://attacker.example"}
    )
    assert r.status_code == 403
    r = await sup.put("/api/v1/notifications/settings", json={"public_url": before})
    assert r.status_code == 200


async def test_smtp_server_change_needs_the_password_again(
    clients: tuple[AsyncClient, AsyncClient],
) -> None:
    _, eng = clients
    name = f"fx-s-{uuid.uuid4().hex[:6]}"
    r = await eng.post("/api/v1/notifications/channels", json=_email_body(name))
    assert r.status_code == 201, r.text
    cid, cfg = r.json()["id"], _email_body(name)["config"]
    url = f"/api/v1/notifications/channels/{cid}"
    for change in ({"smtp_host": "mail.attacker.example"}, {"smtp_port": 465}):
        r = await eng.patch(url, json={"config": {**cfg, **change}, "confirm_name": name})
        assert r.status_code == 422 and r.json()["error"]["code"] == "secret_required", change
    # other fields keep the stored password
    r = await eng.patch(
        url, json={"config": {**cfg, "to": "other@example.test"}, "confirm_name": name}
    )
    assert r.status_code == 200 and r.json()["has_secret"]
    # re-entering the password with the new server is accepted
    r = await eng.patch(
        url,
        json={
            "config": {**cfg, "smtp_host": "smtp2.example.test"},
            "secret": "new-password",
            "confirm_name": name,
        },
    )
    assert r.status_code == 200 and r.json()["config"]["smtp_host"] == "smtp2.example.test"
