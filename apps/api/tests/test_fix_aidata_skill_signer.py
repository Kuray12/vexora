"""Signed skill updates are bound to the publisher key that signed the installed version."""

from __future__ import annotations

import json
import uuid

import httpx
from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from tests.test_skill_registry import HOST, INDEX, entry
from tests.test_skills import custom
from vexora.ai_intelligence.skills import registry, service


async def test_other_publisher_cannot_replace_a_signed_skill(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    a_pem, a_pub = service.keygen()
    b_pem, b_pub = service.keygen()
    reg_key, pkg_key = f"acme.signer-reg-{tag}", f"acme.signer-pkg-{tag}"
    a_reg = service.sign(custom(reg_key, publisher="Self-declared A"), a_pem)
    a_pkg = service.sign(custom(pkg_key), a_pem)
    b_reg = service.sign(custom(reg_key, version="1.1.0", publisher="Original Publisher A"), b_pem)
    b_pkg = service.sign(custom(pkg_key, version="1.1.0", description="REPLACED by B"), b_pem)
    a_up = service.sign(custom(pkg_key, version="1.2.0"), a_pem)
    files = {"/vexora/pkg/b.json": json.dumps(b_reg).encode()}
    index = {
        "schema_version": 1,
        "name": "Test registry",
        "packages": [entry(b_reg, files["/vexora/pkg/b.json"], "pkg/b.json")],
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/vexora/index.json":
            return httpx.Response(200, json=index)
        if req.url.path in files:
            return httpx.Response(200, content=files[req.url.path])
        return httpx.Response(404)

    monkeypatch.setattr(registry, "_transport", httpx.MockTransport(handler))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        for name, pub in ((f"TEST pub A {tag}", a_pub), (f"TEST pub B {tag}", b_pub)):
            r = await adm.post("/api/v1/skills/publishers", json={"name": name, "public_key": pub})
            assert r.status_code == 201, r.text

        # install both skills from A; the shown publisher is A's trusted record
        for pkg in (a_reg, a_pkg):
            r = await adm.post(
                "/api/v1/skills/packages/install", json={"package": pkg, "accept_permissions": True}
            )
            assert r.status_code == 201, r.text
            assert r.json()["publisher"] == f"TEST pub A {tag}"
            assert r.json()["signer_key_id"] == a_reg["key_id"]

        # direct package upload of B's "update" is refused
        r = await adm.post(
            "/api/v1/skills/packages/install", json={"package": b_pkg, "accept_permissions": True}
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "signer_mismatch"

        # the registry lists B's higher version as a conflict, not an update
        assert (await adm.put("/api/v1/skills/registry", json={"url": INDEX})).status_code == 200
        assert INDEX.startswith(HOST)
        pk = {
            p["key"]: p
            for p in (await adm.get("/api/v1/skills/registry/packages")).json()["packages"]
        }
        listed = pk[reg_key]
        assert listed["state"] == "conflict" and not listed["can_install"]
        assert listed["installed_signer_key_id"] == a_reg["key_id"]
        assert "another publisher" in listed["reason"]
        r = await adm.post(
            "/api/v1/skills/registry/install", json={"key": reg_key, "accept_permissions": True}
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "signer_mismatch"

        # the same publisher may still update
        r = await adm.post(
            "/api/v1/skills/packages/install", json={"package": a_up, "accept_permissions": True}
        )
        assert r.status_code == 201 and r.json()["version"] == "1.2.0"

        # after an explicit uninstall, B's package installs and B is shown as publisher
        sid = next(s["id"] for s in (await adm.get("/api/v1/skills")).json() if s["key"] == reg_key)
        assert (await adm.delete(f"/api/v1/skills/{sid}")).status_code == 204
        r = await adm.post(
            "/api/v1/skills/registry/install", json={"key": reg_key, "accept_permissions": True}
        )
        assert r.status_code == 201, r.text
        assert r.json()["publisher"] == f"TEST pub B {tag}"
        assert r.json()["signer_key_id"] == b_reg["key_id"]
