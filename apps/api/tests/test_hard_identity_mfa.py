"""Hardening: TOTP replay lock, step-up for MFA enrolment, session rotation on password change,
recovery-code rotation for SSO accounts, exact acr matching (H13, H14, H15, H16, H19)."""

from __future__ import annotations

import time
from datetime import timedelta

import pyotp
from httpx import AsyncClient
from sqlalchemy import update

from tests.conftest import PASSWORD, login, make_user
from vexora.core.identity import auth_service, oidc
from vexora.core.identity.models import Session, User
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker


async def _enrol(c: AsyncClient, password: str | None = PASSWORD) -> pyotp.TOTP:
    body = {"password": password} if password else {}
    r = await c.post("/api/v1/auth/mfa/setup", json=body)
    assert r.status_code == 200, r.text
    totp = pyotp.TOTP(r.json()["secret"])
    r = await c.post("/api/v1/auth/mfa/enable", json={"code": totp.now(), **body})
    assert r.status_code == 200, r.text
    return totp


# --------------------------------------------------------------------------- H13


async def test_totp_replay_guard_reads_the_locked_row(client: AsyncClient) -> None:
    """A stale in-memory user (another request already used the code) cannot pass again."""
    u = await make_user("viewer")
    await login(client, u)
    totp = await _enrol(client)
    code = totp.at(time.time() + 30)  # next step: valid and unused
    async with get_sessionmaker()() as first, get_sessionmaker()() as second:
        stale = await first.get(User, u.id)
        assert stale is not None
        fresh = await second.get(User, u.id)
        assert fresh is not None
        assert await auth_service.check_second_factor(second, fresh, code) == "totp"
        await second.commit()
        # `stale` still holds the older step in memory; the guard must use the database value.
        assert await auth_service.check_second_factor(first, stale, code) is None
        await first.rollback()


# --------------------------------------------------------------------------- H14


def test_acr_is_matched_exactly() -> None:
    assert not oidc.asserts_mfa({"acr": "nomfa"})
    assert not oidc.asserts_mfa({"acr": "mfa-optional"})
    assert not oidc.asserts_mfa({"acr": "1"})
    assert oidc.asserts_mfa({"acr": "mfa"})
    assert oidc.asserts_mfa({"acr": "http://schemas.openid.net/pape/policies/2007/06/multi-factor"})
    assert oidc.asserts_mfa({"acr": "2"}, frozenset({"2"}))  # configured per provider
    assert oidc.asserts_mfa({"amr": ["pwd", "otp"]})
    assert not oidc.asserts_mfa({"amr": ["pwd"], "acr": "pwd-nomfa"})
    ident = oidc.identity_from({"sub": "s", "acr": "nomfa"}, {}, "groups")
    assert ident.mfa is False


# --------------------------------------------------------------------------- H15


async def test_mfa_enrolment_needs_the_current_password(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    for body in ({}, {"password": "wrong-password"}):
        r = await client.post("/api/v1/auth/mfa/setup", json=body)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_current_password"
    r = await client.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})
    assert r.status_code == 200
    code = pyotp.TOTP(r.json()["secret"]).now()
    r = await client.post("/api/v1/auth/mfa/enable", json={"code": code})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_current_password"
    r = await client.post("/api/v1/auth/mfa/enable", json={"code": code, "password": PASSWORD})
    assert r.status_code == 200 and len(r.json()["codes"]) == 10


async def test_sso_account_enrolment_needs_a_recent_sign_in(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    async with get_sessionmaker()() as db:  # turn it into an SSO account (no password)
        await db.execute(
            update(User).where(User.id == u.id).values(password_hash=None, auth_source="oidc")
        )
        await db.execute(
            update(Session)
            .where(Session.user_id == u.id)
            .values(created_at=utcnow() - timedelta(hours=2))
        )
        await db.commit()
    r = await client.post("/api/v1/auth/mfa/setup")
    assert r.status_code == 403 and r.json()["error"]["code"] == "reauthentication_required"
    async with get_sessionmaker()() as db:
        await db.execute(update(Session).where(Session.user_id == u.id).values(created_at=utcnow()))
        await db.commit()
    totp = await _enrol(client, password=None)

    # H19: an SSO account rotates its recovery codes with a code instead of a password.
    r = await client.post("/api/v1/auth/mfa/recovery-codes", json={"code": "123456"})
    assert r.status_code == 422
    r = await client.post(
        "/api/v1/auth/mfa/recovery-codes", json={"code": totp.at(time.time() + 30)}
    )
    assert r.status_code == 200, r.text
    codes = r.json()["codes"]
    assert len(codes) == 10
    r = await client.post("/api/v1/auth/mfa/recovery-codes", json={"code": codes[0]})
    assert r.status_code == 200, r.text


async def test_local_recovery_rotation_still_needs_the_password(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    totp = await _enrol(client)
    r = await client.post(
        "/api/v1/auth/mfa/recovery-codes", json={"code": totp.at(time.time() + 30)}
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_credentials"
    r = await client.post(
        "/api/v1/auth/mfa/recovery-codes",
        json={"code": totp.at(time.time() + 30), "password": PASSWORD},
    )
    assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- H16


async def test_password_change_rotates_the_current_session(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    old = client.cookies.get("vexora_session")
    r = await client.post(
        "/api/v1/auth/password",
        json={"current_password": PASSWORD, "new_password": "Rotated-Strong-Pass-91"},
    )
    assert r.status_code == 204, r.text
    new = client.cookies.get("vexora_session")
    assert new and new != old
    assert (await client.get("/api/v1/auth/me")).status_code == 200
    client.cookies.set("vexora_session", old or "")
    assert (await client.get("/api/v1/auth/me")).status_code == 401
