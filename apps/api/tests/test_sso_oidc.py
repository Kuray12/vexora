"""OpenID Connect single sign-on against a fake identity provider (real RSA/EC signatures)."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import login, make_user
from vexora.core.identity import oidc
from vexora.core.identity.models import IdentityProvider, Session, User, UserIdentity
from vexora.db.session import get_sessionmaker

ISSUER = "https://203.0.113.10/realms/vexora"
CLIENT_ID = "vexora-web"


def _b64(data: bytes) -> str:
    return oidc.b64url(data)


def _int(n: int) -> str:
    return _b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


class FakeIdP:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec_key = ec.generate_private_key(ec.SECP256R1())
        self.claims: dict[str, Any] = {}
        self.alg = "RS256"
        self.sign_with: Any = None  # another key, to forge a signature
        self.token_requests: list[dict[str, list[str]]] = []

    def jwks(self) -> dict[str, Any]:
        n = self.key.public_key().public_numbers()
        e = self.ec_key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "rsa1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": _int(n.n),
                    "e": _int(n.e),
                },
                {
                    "kty": "EC",
                    "kid": "ec1",
                    "use": "sig",
                    "crv": "P-256",
                    "x": _int(e.x),
                    "y": _int(e.y),
                },
            ]
        }

    def id_token(self, nonce: str) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            **self.claims,
        }
        kid = "ec1" if self.alg == "ES256" else "rsa1"
        header = {"alg": self.alg, "kid": kid, "typ": "JWT"}
        si = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        if self.alg == "none":
            return si + "."
        if self.alg == "ES256":
            der = self.ec_key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))
            r, s = decode_dss_signature(der)
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            key = self.sign_with or self.key
            sig = key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{si}.{_b64(sig)}"

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/realms/vexora/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                    "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                    "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
                    "userinfo_endpoint": f"{ISSUER}/protocol/openid-connect/userinfo",
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        if path.endswith("/certs"):
            return httpx.Response(200, json=self.jwks())
        if path.endswith("/token"):
            form = parse_qs(request.content.decode())
            self.token_requests.append(form)
            if form.get("code") != ["good-code"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            nonce = self.pending_nonce
            return httpx.Response(
                200, json={"id_token": self.id_token(nonce), "access_token": "at-1"}
            )
        if path.endswith("/userinfo"):
            return httpx.Response(200, json={"sub": self.claims.get("sub")})
        return httpx.Response(404)

    pending_nonce = ""


@pytest.fixture
async def idp(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FakeIdP]:
    fake = FakeIdP()
    monkeypatch.setattr(oidc, "_transport", httpx.MockTransport(fake.handler))
    oidc.clear_caches()
    yield fake
    oidc.clear_caches()
    async with get_sessionmaker()() as db:  # leave no enabled provider behind
        await db.execute(update(IdentityProvider).values(enabled=False))
        await db.commit()


async def _provider(admin: AsyncClient, **over: Any) -> dict[str, Any]:
    key = f"kc-{uuid.uuid4().hex[:6]}"
    body = {
        "key": key,
        "display_name": "Keycloak",
        "issuer": ISSUER + "/",
        "client_id": CLIENT_ID,
        "client_secret": "s3cret-value",
        "group_claim": "groups",
        "role_mapping": {"soc-l1": ["soc_analyst_l1"], "soc-l2": ["soc_analyst_l2"]},
        "auto_create": True,
        **over,
    }
    r = await admin.post("/api/v1/identity-providers", json=body)
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["issuer"] == ISSUER and p["has_client_secret"] and "client_secret" not in p
    assert p["redirect_uri"].endswith(f"/api/v1/auth/sso/{key}/callback")
    r = await admin.post(f"/api/v1/identity-providers/{p['id']}/enabled", json={"enabled": True})
    assert r.status_code == 200, r.text
    return p


async def _sso(
    c: AsyncClient, idp: FakeIdP, key: str, *, code: str = "good-code", state: str | None = None
) -> httpx.Response:
    r = await c.get(f"/api/v1/auth/sso/{key}/start", params={"next": "/alerts"})
    assert r.status_code == 303, r.text
    loc = urlsplit(r.headers["location"])
    q = parse_qs(loc.query)
    assert loc.netloc == "203.0.113.10" and q["code_challenge_method"] == ["S256"]
    assert q["client_id"] == [CLIENT_ID] and "openid" in q["scope"][0]
    idp.pending_nonce = q["nonce"][0]
    return await c.get(
        f"/api/v1/auth/sso/{key}/callback", params={"code": code, "state": state or q["state"][0]}
    )


def _client(app: Any) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver")


async def test_provider_admin_validation(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as admin, _client(app) as l2:
        await login(admin, await make_user("super_admin"))
        await login(l2, await make_user("soc_analyst_l2"))
        base = {"key": "kc-x", "display_name": "X", "client_id": "c"}
        r = await admin.post(
            "/api/v1/identity-providers", json={**base, "issuer": "http://idp.example.test"}
        )
        assert r.status_code == 422 and "https" in r.text
        r = await admin.post(
            "/api/v1/identity-providers", json={**base, "issuer": "https://169.254.169.254"}
        )
        assert r.status_code == 422
        r = await admin.post(
            "/api/v1/identity-providers",
            json={**base, "issuer": ISSUER, "role_mapping": {"admins": ["super_admin"]}},
        )
        assert r.status_code == 422 and "super_admin" in r.text
        r = await admin.post(
            "/api/v1/identity-providers", json={**base, "issuer": ISSUER, "scopes": "email"}
        )
        assert r.status_code == 422
        assert (
            await l2.post("/api/v1/identity-providers", json={**base, "issuer": ISSUER})
        ).status_code == 403
        p = await _provider(admin)
        assert any(
            x["key"] == p["key"] for x in (await admin.get("/api/v1/auth/providers")).json()["sso"]
        )
        r = await admin.patch(f"/api/v1/identity-providers/{p['id']}", json={"key": "other"})
        assert r.status_code == 422
        assert (await admin.delete(f"/api/v1/identity-providers/{p['id']}")).status_code == 409


async def test_sso_sign_in_creates_user_and_syncs_roles(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as admin, _client(app) as c:
        await login(admin, await make_user("super_admin"))
        p = await _provider(admin)
        email = f"sso-{uuid.uuid4().hex[:6]}@corp.example.test"
        sub = f"sub-{uuid.uuid4().hex}"
        idp.claims = {
            "sub": sub,
            "email": email,
            "email_verified": True,
            "name": "Sso User",
            "preferred_username": email.split("@")[0],
            "groups": ["soc-l1", "other"],
        }
        r = await _sso(c, idp, p["key"])
        assert r.status_code == 303 and r.headers["location"] == "/alerts", r.headers.get(
            "location"
        )
        tok = idp.token_requests[-1]
        assert tok["client_secret"] == ["s3cret-value"] and tok["code_verifier"][0]
        c.headers["X-CSRF-Token"] = c.cookies.get("vexora_csrf") or ""
        me = (await c.get("/api/v1/auth/me")).json()
        assert me["user"]["email"] == email and me["user"]["auth_source"] == "oidc"
        assert [x["key"] for x in me["user"]["roles"]] == ["soc_analyst_l1"]

        # next sign-in: groups changed -> roles follow; a role the mapping never names stays
        async with get_sessionmaker()() as db:
            user = await db.scalar(select(User).where(User.email == email))
            assert user is not None and user.password_hash is None
        c.cookies.clear()
        idp.claims["groups"] = ["soc-l2"]
        assert (await _sso(c, idp, p["key"])).status_code == 303
        c.headers["X-CSRF-Token"] = c.cookies.get("vexora_csrf") or ""
        assert [x["key"] for x in (await c.get("/api/v1/auth/me")).json()["user"]["roles"]] == [
            "soc_analyst_l2"
        ]

        # no mapped group -> refused
        c.cookies.clear()
        idp.claims["groups"] = []
        r = await _sso(c, idp, p["key"])
        assert r.headers["location"] == "/login?sso_error=no_role"
        # the password-reset and local login paths do not apply to the SSO account
        r = await c.post(
            "/api/v1/auth/login", json={"identifier": email, "password": "anything-at-all"}
        )
        assert r.status_code == 401


async def test_sso_rejects_forged_or_mismatched_tokens(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as admin, _client(app) as c:
        await login(admin, await make_user("super_admin"))
        p = await _provider(admin)
        idp.claims = {
            "sub": "s-forge",
            "email": f"f-{uuid.uuid4().hex[:6]}@corp.example.test",
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        # wrong state
        r = await _sso(c, idp, p["key"], state="tampered-state")
        assert r.headers["location"] == "/login?sso_error=invalid"
        # code refused by the provider
        r = await _sso(c, idp, p["key"], code="bad-code")
        assert r.headers["location"] == "/login?sso_error=invalid"
        # signature from another key
        idp.sign_with = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=invalid"
        idp.sign_with = None
        # alg=none
        idp.alg = "none"
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=invalid"
        # wrong audience
        idp.alg = "RS256"
        idp.claims["aud"] = "someone-else"
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=invalid"
        del idp.claims["aud"]
        # expired
        idp.claims["exp"] = int(time.time()) - 3600
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=invalid"
        del idp.claims["exp"]
        # an EC (ES256) signature is accepted
        idp.alg = "ES256"
        r = await _sso(c, idp, p["key"])
        assert r.headers["location"] == "/alerts"
        # the provider reported an error (user cancelled)
        r = await c.get(f"/api/v1/auth/sso/{p['key']}/callback", params={"error": "access_denied"})
        assert r.headers["location"] == "/login?sso_error=denied"
        # unknown provider
        r = await c.get("/api/v1/auth/sso/nope-nope/start")
        assert r.headers["location"] == "/login?sso_error=unavailable"


async def test_sso_never_takes_over_local_accounts(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as admin, _client(app) as c:
        await login(admin, await make_user("super_admin"))
        local = await make_user("viewer")
        p = await _provider(admin, auto_create=False)
        idp.claims = {
            "sub": "s-local",
            "email": local.email,
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers[
            "location"
        ] == "/login?sso_error=local_account"
        idp.claims = {
            "sub": "s-new",
            "email": f"n-{uuid.uuid4().hex[:6]}@corp.example.test",
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=no_account"
        # explicit linking: unverified e-mail refused, otherwise linked and converted
        await admin.patch(f"/api/v1/identity-providers/{p['id']}", json={"link_existing": True})
        idp.claims = {
            "sub": "s-local",
            "email": local.email,
            "email_verified": False,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=no_account"
        idp.claims["email_verified"] = True
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/alerts"
        async with get_sessionmaker()() as db:
            u = await db.get(User, local.id)
            assert u is not None and u.auth_source == "oidc" and u.password_hash is None
            link = await db.scalar(select(UserIdentity).where(UserIdentity.user_id == local.id))
            assert link is not None and link.subject == "s-local"
        # allowed domains
        await admin.patch(
            f"/api/v1/identity-providers/{p['id']}", json={"allowed_domains": ["other.example"]}
        )
        c.cookies.clear()
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/login?sso_error=domain"


async def test_sso_and_vexora_mfa(app, idp: FakeIdP) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as admin, _client(app) as c:
        await login(admin, await make_user("super_admin"))
        p = await _provider(admin)
        email = f"m-{uuid.uuid4().hex[:6]}@corp.example.test"
        idp.claims = {
            "sub": f"s-{uuid.uuid4().hex}",
            "email": email,
            "email_verified": True,
            "groups": ["soc-l1"],
        }
        assert (await _sso(c, idp, p["key"])).headers["location"] == "/alerts"
        c.headers["X-CSRF-Token"] = c.cookies.get("vexora_csrf") or ""
        secret = (await c.post("/api/v1/auth/mfa/setup")).json()["secret"]
        totp = pyotp.TOTP(secret)
        assert (
            await c.post("/api/v1/auth/mfa/enable", json={"code": totp.now()})
        ).status_code == 200

        # VEXORA MFA is still asked after SSO
        c.cookies.clear()
        r = await _sso(c, idp, p["key"])
        assert r.headers["location"] == "/login?mfa=1&next=/alerts"
        assert (await c.get("/api/v1/auth/me")).status_code == 401
        c.headers["X-CSRF-Token"] = c.cookies.get("vexora_csrf") or ""
        r = await c.post("/api/v1/auth/mfa/verify", json={"code": totp.at(time.time() + 30)})
        assert r.status_code == 200, r.text

        # a trusted provider that asserted MFA skips the VEXORA code
        await admin.patch(f"/api/v1/identity-providers/{p['id']}", json={"trust_idp_mfa": True})
        c.cookies.clear()
        idp.claims["amr"] = ["pwd", "mfa"]
        r = await _sso(c, idp, p["key"])
        assert r.headers["location"] == "/alerts"
        async with get_sessionmaker()() as db:
            s = await db.scalar(
                select(Session)
                .join(User)
                .where(User.email == email)
                .order_by(Session.created_at.desc())
            )
            assert s is not None and s.auth_method == "sso_mfa" and s.mfa_verified
