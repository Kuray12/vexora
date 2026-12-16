"""MFA recovery codes and self-service password reset by e-mail."""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import PASSWORD, SYSTEM, login, make_user
from vexora.core.audit.models import AuditLog
from vexora.core.identity import auth_service
from vexora.core.identity.models import MfaRecoveryCode, PasswordResetToken, User
from vexora.core.settings import service as settings_service
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.notify import service as notify
from vexora.integrations.notify.models import NotificationChannel

NEW_PASSWORD = "Another-Strong-Passphrase-2026!"


def test_recovery_code_format() -> None:
    codes = {auth_service.new_recovery_code() for _ in range(200)}
    assert len(codes) == 200
    for c in codes:
        assert re.fullmatch(r"[2-9A-HJKMNP-Z]{5}-[2-9A-HJKMNP-Z]{5}", c)
        assert auth_service.normalize_recovery_code(c.lower().replace("-", " ")) == c.replace(
            "-", ""
        )
    assert auth_service.normalize_recovery_code("123456") is None
    assert auth_service.normalize_recovery_code("ABCDE-FGHI0") is None  # 0 is not used


async def _enable_mfa(c: AsyncClient) -> tuple[pyotp.TOTP, list[str]]:
    secret = (await c.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})).json()["secret"]
    totp = pyotp.TOTP(secret)
    r = await c.post("/api/v1/auth/mfa/enable", json={"code": totp.now(), "password": PASSWORD})
    assert r.status_code == 200, r.text
    return totp, r.json()["codes"]


async def test_recovery_codes_sign_in_once_and_regenerate(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    totp, codes = await _enable_mfa(client)
    assert len(codes) == len(set(codes)) == 10
    assert (await client.get("/api/v1/auth/mfa/recovery-codes")).json() == {"remaining": 10}
    async with get_sessionmaker()() as db:
        stored = (
            await db.scalars(
                select(MfaRecoveryCode.code_hash).where(MfaRecoveryCode.user_id == u.id)
            )
        ).all()
        assert len(stored) == 10 and not any(c.replace("-", "") in h for c in codes for h in stored)

    # sign in with a recovery code (lower case, no dash is accepted)
    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    assert (await login(client, u))["status"] == "mfa_required"
    code = codes[0].lower().replace("-", "")
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": code})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = client.cookies.get("vexora_csrf") or ""
    assert (await client.get("/api/v1/auth/mfa/recovery-codes")).json() == {"remaining": 9}
    async with get_sessionmaker()() as db:
        used = await db.scalar(
            select(AuditLog).where(
                AuditLog.action == "auth.mfa_recovery_code_used", AuditLog.resource_id == str(u.id)
            )
        )
        assert used is not None and used.details["remaining"] == 9

    # the same code cannot be used twice
    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    await login(client, u)
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": codes[0]})
    assert r.status_code == 401
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": codes[1]})
    assert r.status_code == 200
    client.headers["X-CSRF-Token"] = client.cookies.get("vexora_csrf") or ""

    # regenerating needs the password and a TOTP code; old codes stop working
    bad = await client.post(
        "/api/v1/auth/mfa/recovery-codes", json={"password": "wrong-password", "code": totp.now()}
    )
    assert bad.status_code == 422
    r = await client.post(
        "/api/v1/auth/mfa/recovery-codes",
        json={"password": u.password, "code": totp.at(utcnow().timestamp() + 30)},
    )
    assert r.status_code == 200, r.text
    fresh = r.json()["codes"]
    assert not set(fresh) & set(codes)
    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    await login(client, u)
    assert (
        await client.post("/api/v1/auth/mfa/verify", json={"code": codes[2]})
    ).status_code == 401
    assert (
        await client.post("/api/v1/auth/mfa/verify", json={"code": fresh[0]})
    ).status_code == 200


async def test_disabling_or_resetting_mfa_drops_recovery_codes(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as c,
        AsyncClient(transport=t, base_url="http://testserver") as admin,
    ):
        u = await make_user("viewer")
        await login(c, u)
        _, codes = await _enable_mfa(c)
        # a recovery code also confirms disabling MFA
        r = await c.post(
            "/api/v1/auth/mfa/disable", json={"password": u.password, "code": codes[0]}
        )
        assert r.status_code == 204, r.text
        async with get_sessionmaker()() as db:
            assert not (
                await db.scalars(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == u.id))
            ).all()
        _, codes = await _enable_mfa(c)
        await login(admin, await make_user("super_admin"))
        assert (await admin.post(f"/api/v1/users/{u.id}/reset-mfa")).status_code == 200
        async with get_sessionmaker()() as db:
            assert not (
                await db.scalars(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == u.id))
            ).all()


# --------------------------------------------------------------------------- password reset


@pytest.fixture
async def reset_enabled(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[list[dict[str, Any]]]:
    """Turn the feature on with a fake SMTP server; restore everything afterwards."""
    sent: list[dict[str, Any]] = []

    def fake_send(cfg: dict[str, Any], pw: str | None, subject: str, text: str, body: str) -> None:
        sent.append({"to": cfg["to"], "subject": subject, "text": text, "html": body})

    monkeypatch.setattr(notify, "_smtp_send", fake_send)
    name = f"0-account-mail-{uuid.uuid4().hex[:6]}"
    async with get_sessionmaker()() as db:
        old_notify = await db.get(SystemSetting, notify.SETTINGS_KEY)
        old_value = dict(old_notify.value) if old_notify else None
        if old_notify:
            old_notify.value = {
                **(old_notify.value or {}),
                "public_url": "https://soc.example.test",
            }
        else:
            db.add(
                SystemSetting(
                    key=notify.SETTINGS_KEY, value={"public_url": "https://soc.example.test"}
                )
            )
        cid = uuid.uuid4()
        db.add(
            NotificationChannel(
                id=cid,
                kind="email",
                name=name,
                enabled=True,
                config={
                    "smtp_host": "smtp.example.test",
                    "smtp_port": 587,
                    "from_address": "soc@example.test",
                    "to": ["team@example.test"],
                    "username": None,
                },
                rules={},
            )
        )
        await db.commit()
        await settings_service.update(
            db,
            SYSTEM,
            settings_service.SettingsPatch(
                security=settings_service.SecurityPatch(
                    self_service_password_reset=True, account_mail_channel_id=str(cid)
                )
            ),
        )
    yield sent
    async with get_sessionmaker()() as db:
        await settings_service.update(
            db,
            SYSTEM,
            settings_service.SettingsPatch(
                security=settings_service.SecurityPatch(
                    self_service_password_reset=False, account_mail_channel_id=""
                )
            ),
        )
        ch = await db.scalar(select(NotificationChannel).where(NotificationChannel.name == name))
        if ch:
            await db.delete(ch)
        row = await db.get(SystemSetting, notify.SETTINGS_KEY)
        if row is not None:
            if old_value is None:
                await db.delete(row)
            else:
                row.value = old_value
        await db.commit()


def _token(mail: dict[str, Any]) -> str:
    m = re.search(r"https://soc\.example\.test/login/reset#token=([A-Za-z0-9_-]+)", mail["text"])
    assert m, mail["text"]
    return m.group(1)


async def test_reset_not_offered_by_default(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/auth/providers")).json()[
        "self_service_password_reset"
    ] is False
    u = await make_user("viewer")
    r = await client.post("/api/v1/auth/password/forgot", json={"identifier": u.email})
    assert r.status_code == 202
    async with get_sessionmaker()() as db:
        assert not (
            await db.scalars(select(PasswordResetToken).where(PasswordResetToken.user_id == u.id))
        ).all()


async def test_password_reset_by_email(
    client: AsyncClient, reset_enabled: list[dict[str, Any]]
) -> None:
    sent = reset_enabled
    assert (await client.get("/api/v1/auth/providers")).json()["self_service_password_reset"]
    u = await make_user("viewer")
    other = AsyncClient(transport=client._transport, base_url="http://testserver")
    await login(other, u)  # an existing session

    # unknown accounts get the same answer and no mail
    unknown = await client.post(
        "/api/v1/auth/password/forgot", json={"identifier": "nobody@example.test"}
    )
    known = await client.post("/api/v1/auth/password/forgot", json={"identifier": u.username})
    assert unknown.status_code == known.status_code == 202
    assert unknown.json() == known.json()
    assert len(sent) == 1 and sent[0]["to"] == [u.email]
    first = _token(sent[0])
    async with get_sessionmaker()() as db:
        row = await db.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == u.id))
        assert row is not None and first not in row.token_hash  # hash only

    # a second request invalidates the first link
    await client.post("/api/v1/auth/password/forgot", json={"identifier": u.email})
    token = _token(sent[1])
    r = await client.post(
        "/api/v1/auth/password/reset", json={"token": first, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_reset_token"

    # the password policy applies
    r = await client.post(
        "/api/v1/auth/password/reset", json={"token": token, "new_password": "short"}
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "password_policy"

    r = await client.post(
        "/api/v1/auth/password/reset", json={"token": token, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 204, r.text
    # single use; every session is signed out; the new password works
    r = await client.post(
        "/api/v1/auth/password/reset", json={"token": token, "new_password": NEW_PASSWORD + "x"}
    )
    assert r.status_code == 422
    assert (await other.get("/api/v1/auth/me")).status_code == 401
    await other.aclose()
    u.password = NEW_PASSWORD
    assert (await login(client, u))["status"] == "authenticated"


async def test_password_reset_token_expires_and_skips_ineligible(
    client: AsyncClient, reset_enabled: list[dict[str, Any]]
) -> None:
    sent = reset_enabled
    u = await make_user("viewer")
    await client.post("/api/v1/auth/password/forgot", json={"identifier": u.email})
    token = _token(sent[-1])
    async with get_sessionmaker()() as db:
        await db.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == u.id)
            .values(expires_at=utcnow() - timedelta(seconds=1))
        )
        await db.commit()
    r = await client.post(
        "/api/v1/auth/password/reset", json={"token": token, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 422

    # disabled and SSO accounts do not get a mail
    d, sso = await make_user("viewer"), await make_user("viewer")
    async with get_sessionmaker()() as db:
        await db.execute(update(User).where(User.id == d.id).values(is_active=False))
        await db.execute(update(User).where(User.id == sso.id).values(auth_source="oidc"))
        await db.commit()
    n = len(sent)
    for x in (d, sso):
        assert (
            await client.post("/api/v1/auth/password/forgot", json={"identifier": x.email})
        ).status_code == 202
    assert len(sent) == n
