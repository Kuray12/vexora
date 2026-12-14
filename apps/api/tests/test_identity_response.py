"""Identity response connectors: Entra ID and Okta (mocked APIs, nothing real contacted)."""

from __future__ import annotations

import json

import httpx
import pytest

from vexora.api.errors import ValidationFailed
from vexora.automation.response import adapters as ad
from vexora.automation.response.capabilities import CAPABILITIES, validate_target
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.vendors import BY_KEY


def graph(users: dict[str, dict]) -> tuple[httpx.MockTransport, list[httpx.Request]]:  # type: ignore[type-arg]
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        u = str(req.url)
        if "login.microsoftonline.com" in u:
            assert b"grant_type=client_credentials" in req.content
            return httpx.Response(200, json={"access_token": "T"})
        assert req.headers["Authorization"] == "Bearer T"
        if req.method == "GET" and "/users/" in u:
            key = u.split("/users/")[1].split("?")[0]
            from urllib.parse import unquote

            user = users.get(unquote(key))
            return httpx.Response(200, json=user) if user else httpx.Response(404, json={})
        if req.method == "GET" and u.split("?")[0].endswith("/users"):
            return httpx.Response(200, json={"value": []})
        return httpx.Response(204)

    return httpx.MockTransport(h), seen


def test_user_target_validation() -> None:
    cap = CAPABILITIES["identity.disable_user"]
    assert validate_target(cap, "A.User@Example.com", {})[0] == "a.user@example.com"
    with pytest.raises(ValidationFailed):
        validate_target(cap, "bad user; drop", {})
    assert BY_KEY[("microsoft", "entra-id")].kind == "identity"
    assert set(BY_KEY[("okta", "workforce-identity")].capabilities) == {
        "identity.disable_user",
        "identity.enable_user",
        "identity.revoke_sessions",
    }


async def test_entra_plan_execute_and_protected_accounts() -> None:
    users = {
        "a.user@example.com": {
            "id": "u1",
            "userPrincipalName": "a.user@example.com",
            "displayName": "A",
            "accountEnabled": True,
        },
        "breakglass@example.com": {
            "id": "u0",
            "userPrincipalName": "breakglass@example.com",
            "accountEnabled": True,
        },
    }
    tr, seen = graph(users)
    e = ad.EntraID(
        tenant_id="example.onmicrosoft.com",
        client_id="cid-123456",
        client_secret="s" * 10,
        protected_users="breakglass@*, admin-*@example.com",
        transport=tr,
    )
    t = await e.test_connection()
    assert t.ok
    p = await e.plan("identity.disable_user", "a.user@example.com", {})
    assert p.calls == [{"method": "PATCH", "path": "/users/u1", "json": {"accountEnabled": False}}]
    await e.execute(p)
    assert any(
        r.method == "PATCH" and json.loads(r.content) == {"accountEnabled": False} for r in seen
    )
    r = await e.plan("identity.revoke_sessions", "a.user@example.com", {})
    assert r.calls[0]["path"] == "/users/u1/revokeSignInSessions" and r.reversible is False
    with pytest.raises(ConnectorError, match="already enabled"):
        await e.plan("identity.enable_user", "a.user@example.com", {})
    for cap in ("identity.disable_user", "identity.revoke_sessions"):
        with pytest.raises(ConnectorError, match="protected"):
            await e.plan(cap, "breakglass@example.com", {})
    with pytest.raises(ConnectorError):
        await e.plan("identity.disable_user", "nobody@example.com", {})
    await e.aclose()


async def test_okta_lifecycle_and_sessions() -> None:
    calls: list[httpx.Request] = []
    status = {"s": "ACTIVE"}

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        assert req.headers["Authorization"] == "SSWS tok-12345678"
        u = req.url.path
        if req.method == "GET" and u == "/api/v1/users":
            return httpx.Response(200, json=[])
        if req.method == "GET" and u.startswith("/api/v1/users/"):
            return httpx.Response(
                200,
                json={
                    "id": "00u1",
                    "status": status["s"],
                    "profile": {"login": "a.user@example.com"},
                },
            )
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={})

    o = ad.Okta(
        url="https://example.okta.com",
        api_token="tok-12345678",
        protected_users="superadmin@example.com",
        transport=httpx.MockTransport(h),
    )
    assert (await o.test_connection()).ok
    p = await o.plan("identity.disable_user", "a.user@example.com", {})
    assert p.calls[0]["path"] == "/api/v1/users/00u1/lifecycle/suspend"
    s = await o.plan("identity.revoke_sessions", "a.user@example.com", {})
    await o.execute(s)
    assert any(r.method == "DELETE" and r.url.path.endswith("/sessions") for r in calls)
    with pytest.raises(ConnectorError, match="not SUSPENDED"):
        await o.plan("identity.enable_user", "a.user@example.com", {})
    status["s"] = "SUSPENDED"
    assert (
        (await o.plan("identity.enable_user", "a.user@example.com", {}))
        .calls[0]["path"]
        .endswith("/unsuspend")
    )
    with pytest.raises(ConnectorError, match="protected"):
        await o.plan("identity.disable_user", "superadmin@example.com", {})
    await o.aclose()
