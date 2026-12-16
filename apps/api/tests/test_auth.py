"""Integration tests: authentication, sessions, CSRF, lockout, MFA."""

from __future__ import annotations

import time
from datetime import timedelta

import pyotp
from httpx import AsyncClient
from sqlalchemy import select, update

from tests.conftest import PASSWORD, login, make_user
from vexora.core.audit.models import AuditLog
from vexora.core.identity.models import Session, User
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker


async def test_login_me_logout(client: AsyncClient) -> None:
    u = await make_user("soc_analyst_l1")
    assert (await login(client, u))["status"] == "authenticated"
    me = (await client.get("/api/v1/auth/me")).json()
    assert me["user"]["email"] == u.email
    assert "alerts.read" in me["permissions"]
    assert "users.manage" not in me["permissions"]
    assert me["restrictions"] == []

    r = await client.post("/api/v1/auth/logout")
    assert r.status_code == 204
    client.cookies.clear()
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_session_cookie_flags(client: AsyncClient) -> None:
    u = await make_user("viewer")
    r = await client.post(
        "/api/v1/auth/login", json={"identifier": u.username, "password": u.password}
    )
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("vexora_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("vexora_csrf="))
    assert "HttpOnly" in session_cookie and "samesite=lax" in session_cookie.lower()
    assert "HttpOnly" not in csrf_cookie
    assert "Max-Age" not in session_cookie  # not remember-me: browser-session cookie


async def test_failed_login_is_generic(client: AsyncClient) -> None:
    u = await make_user("viewer")
    bad_pw = await client.post(
        "/api/v1/auth/login", json={"identifier": u.email, "password": "nope"}
    )
    unknown = await client.post(
        "/api/v1/auth/login", json={"identifier": "ghost@test.vexora.invalid", "password": "nope"}
    )
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json()["error"]["message"] == unknown.json()["error"]["message"]
    assert (
        bad_pw.json()["error"]["code"] == unknown.json()["error"]["code"] == "invalid_credentials"
    )


async def test_lockout_after_threshold(client: AsyncClient) -> None:
    u = await make_user("viewer")
    for _ in range(5):
        r = await client.post("/api/v1/auth/login", json={"identifier": u.email, "password": "bad"})
        assert r.status_code == 401
    # Correct password is now rejected with the same generic error.
    r = await client.post("/api/v1/auth/login", json={"identifier": u.email, "password": PASSWORD})
    assert r.status_code == 401
    async with get_sessionmaker()() as db:
        user = await db.get(User, u.id)
        assert user and user.locked_until and user.locked_until > utcnow()
        reasons = (
            await db.scalars(
                select(AuditLog.details["reason"].astext).where(
                    AuditLog.resource_id == str(u.id), AuditLog.action == "auth.login"
                )
            )
        ).all()
        assert "locked" in reasons and "bad_password" in reasons
        assert await db.scalar(
            select(AuditLog.id).where(
                AuditLog.action == "auth.lockout", AuditLog.resource_id == str(u.id)
            )
        )


async def test_disabled_user_cannot_login(client: AsyncClient) -> None:
    u = await make_user("viewer")
    async with get_sessionmaker()() as db:
        await db.execute(update(User).where(User.id == u.id).values(is_active=False))
        await db.commit()
    r = await client.post(
        "/api/v1/auth/login", json={"identifier": u.email, "password": u.password}
    )
    assert r.status_code == 401


async def test_account_rate_limit(client: AsyncClient) -> None:
    ident = "ratelimit-target@test.vexora.invalid"
    codes = [
        (
            await client.post("/api/v1/auth/login", json={"identifier": ident, "password": "x"})
        ).status_code
        for _ in range(11)
    ]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


async def test_csrf_required_for_mutations(client: AsyncClient) -> None:
    u = await make_user("soc_analyst_l1")
    await login(client, u)
    del client.headers["X-CSRF-Token"]
    r = await client.post("/api/v1/auth/logout")
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    client.headers["X-CSRF-Token"] = "forged"
    assert (await client.post("/api/v1/auth/logout")).status_code == 403
    # Safe methods do not need it.
    assert (await client.get("/api/v1/auth/me")).status_code == 200


async def test_idle_timeout(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    async with get_sessionmaker()() as db:
        await db.execute(
            update(Session)
            .where(Session.user_id == u.id)
            .values(last_seen_at=utcnow() - timedelta(minutes=61))
        )
        await db.commit()
    r = await client.get("/api/v1/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired"
    async with get_sessionmaker()() as db:
        sess = await db.scalar(select(Session).where(Session.user_id == u.id))
        assert sess and sess.revoked_reason == "idle_timeout"


async def test_must_change_password_restricts_session(client: AsyncClient) -> None:
    u = await make_user("auditor", must_change=True)
    await login(client, u)
    me = (await client.get("/api/v1/auth/me")).json()
    assert me["restrictions"] == ["password_change_required"]
    r = await client.get("/api/v1/audit/logs")
    assert r.status_code == 403 and r.json()["error"]["code"] == "password_change_required"

    bad = await client.post(
        "/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "short"}
    )
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "password_policy"
    ok = await client.post(
        "/api/v1/auth/password",
        json={"current_password": PASSWORD, "new_password": "A-new-Strong-pass-42"},
    )
    assert ok.status_code == 204
    assert (await client.get("/api/v1/audit/logs")).status_code == 200


async def test_password_change_revokes_other_sessions(app) -> None:  # type: ignore[no-untyped-def]
    from httpx import ASGITransport

    u = await make_user("viewer")
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as a,
        AsyncClient(transport=t, base_url="http://testserver") as b,
    ):
        await login(a, u)
        await login(b, u)
        r = await a.post(
            "/api/v1/auth/password",
            json={"current_password": PASSWORD, "new_password": "Brand-New-Pass-77"},
        )
        assert r.status_code == 204
        assert (await a.get("/api/v1/auth/me")).status_code == 200
        assert (await b.get("/api/v1/auth/me")).status_code == 401


async def test_mfa_enrolment_and_login(client: AsyncClient) -> None:
    u = await make_user("soc_analyst_l2")
    await login(client, u)
    setup = (await client.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/VEXORA:")
    totp = pyotp.TOTP(setup["secret"])
    assert (
        await client.post("/api/v1/auth/mfa/enable", json={"code": "000000", "password": PASSWORD})
    ).status_code == 422
    enabled = await client.post(
        "/api/v1/auth/mfa/enable", json={"code": totp.now(), "password": PASSWORD}
    )
    assert enabled.status_code == 200 and len(enabled.json()["codes"]) == 10

    # The secret is stored encrypted, never in plaintext.
    async with get_sessionmaker()() as db:
        user = await db.get(User, u.id)
        assert (
            user and user.mfa_enabled and setup["secret"] not in (user.mfa_secret_encrypted or "")
        )

    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    assert (await login(client, u))["status"] == "mfa_required"
    pending_token = client.cookies.get("vexora_session")
    # A pending-MFA session cannot use the API.
    assert (await client.get("/api/v1/auth/me")).status_code == 401

    # The code used during enrolment cannot be replayed.
    async with get_sessionmaker()() as db:
        user = await db.get(User, u.id)
        assert user and user.mfa_last_used_step is not None
    next_code = totp.at(time.time() + 30)  # next step: valid (±1 window) and unused
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": next_code})
    assert r.status_code == 200, r.text
    client.headers["X-CSRF-Token"] = client.cookies.get("vexora_csrf") or ""
    # Session token rotated after MFA (fixation defence).
    assert client.cookies.get("vexora_session") != pending_token
    assert (await client.get("/api/v1/auth/me")).status_code == 200

    # Replaying the same code on a new login fails.
    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    await login(client, u)
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": next_code})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_mfa_code"


async def test_mfa_attempts_exhaust_session(client: AsyncClient) -> None:
    u = await make_user("viewer")
    await login(client, u)
    secret = (await client.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})).json()[
        "secret"
    ]
    await client.post(
        "/api/v1/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now(), "password": PASSWORD}
    )
    await client.post("/api/v1/auth/logout")
    client.cookies.clear()
    await login(client, u)
    for _ in range(5):
        r = await client.post("/api/v1/auth/mfa/verify", json={"code": "111111"})
        assert r.status_code == 401
    r = await client.post("/api/v1/auth/mfa/verify", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired"


async def test_cannot_revoke_other_users_session(app) -> None:  # type: ignore[no-untyped-def]
    from httpx import ASGITransport

    a_user, b_user = await make_user("viewer"), await make_user("viewer")
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as a,
        AsyncClient(transport=t, base_url="http://testserver") as b,
    ):
        await login(a, a_user)
        await login(b, b_user)
        b_session = (await b.get("/api/v1/auth/me")).json()["session"]["id"]
        r = await a.delete(f"/api/v1/auth/sessions/{b_session}")
        assert r.status_code == 404
        assert (await b.get("/api/v1/auth/me")).status_code == 200


async def test_unauthenticated_requests_rejected(client: AsyncClient) -> None:
    for path in (
        "/api/v1/users",
        "/api/v1/roles",
        "/api/v1/audit/logs",
        "/api/v1/settings",
        "/api/v1/dashboard/summary",
        "/api/v1/auth/me",
    ):
        r = await client.get(path)
        assert r.status_code == 401, path
        assert set(r.json()["error"]) >= {"code", "message", "request_id"}


async def test_forged_session_cookie_rejected(client: AsyncClient) -> None:
    client.cookies.set("vexora_session", "forged-token-value")
    assert (await client.get("/api/v1/auth/me")).status_code == 401
