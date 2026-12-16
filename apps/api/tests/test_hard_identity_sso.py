"""Hardening: "trust e-mail" provider option, session revocation on account linking, pinned
public URL for reset links and SSO callbacks (NV06 follow-up, H17, H18)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select, update

from tests.conftest import login, make_user
from tests.test_account_recovery import reset_enabled  # noqa: F401
from tests.test_sso_oidc import FakeIdP, _client, _provider, _sso, idp  # noqa: F401
from vexora.api.context import RequestContext
from vexora.core.audit.models import AuditLog
from vexora.core.identity import password_reset, sso
from vexora.core.identity.models import IdentityProvider, User
from vexora.db.session import get_sessionmaker


async def test_trust_email_option(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as c:
        await login(sup, await make_user("super_admin"))
        p = await _provider(sup, trust_email=True)
        assert p["trust_email"] is True and p["mfa_acr_values"] == []
        assert all(not k.startswith("$") for k in p["role_mapping"])

        # no email_verified claim (Entra ID): accepted because the admin opted in
        email = f"t-{uuid.uuid4().hex[:6]}@corp.example.test"
        idp.claims = {"sub": f"s-{uuid.uuid4().hex}", "email": email, "groups": ["soc-l1"]}
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/alerts"

        # an explicit false is never accepted
        c.cookies.clear()
        idp.claims = {
            "sub": f"s-{uuid.uuid4().hex}",
            "email": f"f-{uuid.uuid4().hex[:6]}@corp.example.test",
            "email_verified": False,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=no_account"

        # a privileged account is never matched on a trusted (unverified) e-mail
        victim = await make_user("administrator")
        async with get_sessionmaker()() as db:
            await db.execute(
                update(User)
                .where(User.id == victim.id)
                .values(auth_source="oidc", password_hash=None)
            )
            await db.commit()
        c.cookies.clear()
        idp.claims = {"sub": f"s-{uuid.uuid4().hex}", "email": victim.email, "groups": ["soc-l1"]}
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=no_account"

        # the option can be switched off again; the group mapping is untouched
        r = await sup.patch(f"/api/v1/identity-providers/{p['id']}", json={"trust_email": False})
        assert r.status_code == 200 and r.json()["trust_email"] is False
        assert r.json()["role_mapping"] == p["role_mapping"]
        async with get_sessionmaker()() as db:
            row = await db.get(IdentityProvider, uuid.UUID(p["id"]))
            assert row is not None and not sso.trusts_email(row)
        r = await sup.patch(
            f"/api/v1/identity-providers/{p['id']}",
            json={"role_mapping": {"$options": ["viewer"]}},
        )
        assert r.status_code == 422


async def test_link_existing_revokes_the_local_sessions(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with _client(app) as sup, _client(app) as c, _client(app) as old:
        await login(sup, await make_user("super_admin"))
        p = await _provider(sup, auto_create=False, link_existing=True)
        local = await make_user("viewer")
        await login(old, local)
        assert (await old.get("/api/v1/auth/me")).status_code == 200
        idp.claims = {
            "sub": f"s-{uuid.uuid4().hex}",
            "email": local.email,
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/alerts"
        assert (await old.get("/api/v1/auth/me")).status_code == 401
        async with get_sessionmaker()() as db:
            u = await db.get(User, local.id)
            assert u is not None and u.auth_source == "oidc" and u.password_hash is None


async def test_privileged_reset_mail_needs_a_pinned_url(
    reset_enabled: list[dict[str, Any]],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = reset_enabled
    monkeypatch.delenv(password_reset.PINNED_URL_ENV, raising=False)
    admin = await make_user("administrator")
    viewer = await make_user("viewer")
    ctx = RequestContext(ip="127.0.0.1")
    async with get_sessionmaker()() as db:
        await password_reset.request_reset(db, ctx, admin.email)
        assert sent == []
        reason = await db.scalar(
            select(AuditLog.details["reason"].astext)
            .where(
                AuditLog.action == "auth.password_reset_request",
                AuditLog.actor_user_id == admin.id,
            )
            .order_by(AuditLog.occurred_at.desc())
        )
        assert reason == "privileged_needs_pinned_url"
        await password_reset.request_reset(db, ctx, viewer.email)  # unprivileged: unchanged
        assert len(sent) == 1 and "https://soc.example.test/login/reset#token=" in sent[0]["text"]

        monkeypatch.setenv(password_reset.PINNED_URL_ENV, "https://pinned.example.test/")
        await password_reset.request_reset(db, ctx, admin.email)
        assert len(sent) == 2 and sent[1]["to"] == [admin.email]
        assert "https://pinned.example.test/login/reset#token=" in sent[1]["text"]
        assert "soc.example.test" not in sent[1]["text"]
        assert (await sso.redirect_uri(db, "http://testserver", "kc")).startswith(
            "https://pinned.example.test/api/v1/auth/sso/kc/"
        )
