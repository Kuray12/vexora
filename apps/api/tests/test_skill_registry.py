"""Remote skill registry: configuration, index listing, verified installs (httpx MockTransport).

Hosts are IP literals from TEST-NET-3 so no DNS lookup happens; nothing leaves the process.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from tests.test_skills import custom
from vexora.ai_intelligence.skills import registry, service
from vexora.core.audit.models import AuditLog
from vexora.db.session import get_sessionmaker

HOST = "https://203.0.113.10"
INDEX = f"{HOST}/vexora/index.json"


def entry(pkg: dict[str, Any], body: bytes, path: str, **over: Any) -> dict[str, Any]:
    return {
        "key": pkg["manifest"]["key"],
        "version": pkg["manifest"]["version"],
        "title": pkg["manifest"]["name"],
        "publisher_key_id": pkg["key_id"],
        "download_url": path,
        "sha256": hashlib.sha256(body).hexdigest(),
        **over,
    }


async def test_registry_listing_and_verified_install(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    trusted_pem, trusted_pub = service.keygen()
    other_pem, _ = service.keygen()
    good = service.sign(custom(f"acme.reg-good-{tag}"), trusted_pem)
    untrusted = service.sign(custom(f"acme.reg-untrusted-{tag}"), other_pem)
    tampered = service.sign(custom(f"acme.reg-tampered-{tag}"), trusted_pem)
    files = {
        "/vexora/pkg/good.json": json.dumps(good).encode(),
        "/vexora/pkg/untrusted.json": json.dumps(untrusted).encode(),
        "/vexora/pkg/tampered.json": json.dumps(tampered).encode(),
    }
    index = {
        "schema_version": 1,
        "name": "Test registry",
        "packages": [
            entry(good, files["/vexora/pkg/good.json"], "pkg/good.json"),
            entry(untrusted, files["/vexora/pkg/untrusted.json"], "pkg/untrusted.json"),
            # index lists the hash of other bytes than the server delivers
            entry(tampered, b"something else", "/vexora/pkg/tampered.json"),
            entry(
                good,
                files["/vexora/pkg/good.json"],
                "https://198.51.100.20/pkg/good.json",
                key=f"acme.reg-offhost-{tag}",
            ),
        ],
    }
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        path = req.url.path
        if path == "/vexora/old-index.json":  # same-host redirect is followed
            return httpx.Response(302, headers={"location": "/vexora/index.json"})
        if path == "/vexora/evil-index.json":  # cross-host redirect is refused
            return httpx.Response(302, headers={"location": "https://198.51.100.20/x.json"})
        if path == "/vexora/big-index.json":
            return httpx.Response(200, content=b"[" + b" " * (registry.MAX_INDEX + 10) + b"]")
        if path == "/vexora/index.json":
            return httpx.Response(200, json=index)
        if path in files:
            return httpx.Response(200, content=files[path])
        return httpx.Response(404)

    monkeypatch.setattr(registry, "_transport", httpx.MockTransport(handler))

    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(adm, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))

        # configuration: skills.manage, https only, never a metadata address
        assert (await l2.put("/api/v1/skills/registry", json={"url": INDEX})).status_code == 403
        bad = await adm.put("/api/v1/skills/registry", json={"url": "http://203.0.113.10/i.json"})
        assert bad.status_code == 422
        meta = await adm.put(
            "/api/v1/skills/registry", json={"url": "https://169.254.169.254/latest/index.json"}
        )
        assert meta.status_code == 422
        r = await adm.put("/api/v1/skills/registry", json={"url": f"{HOST}/vexora/evil-index.json"})
        assert r.status_code == 200
        r = await l2.get("/api/v1/skills/registry/packages")
        assert r.status_code == 422 and "another host" in r.json()["error"]["message"]
        assert not any("198.51.100.20" in u for u in seen)
        await adm.put("/api/v1/skills/registry", json={"url": f"{HOST}/vexora/big-index.json"})
        r = await l2.get("/api/v1/skills/registry/packages")
        assert r.status_code == 422 and "larger than" in r.json()["error"]["message"]

        r = await adm.put("/api/v1/skills/registry", json={"url": f"{HOST}/vexora/old-index.json"})
        assert r.status_code == 200
        assert (await l2.get("/api/v1/skills/registry")).json()["url"].endswith("old-index.json")

        # the publisher of "good" is trusted, the other key is not
        assert (
            await adm.post(
                "/api/v1/skills/publishers",
                json={"name": f"TEST registry publisher {tag}", "public_key": trusted_pub},
            )
        ).status_code == 201

        listing = (await l2.get("/api/v1/skills/registry/packages")).json()
        assert listing["configured"] and listing["name"] == "Test registry"
        pk = {p["key"]: p for p in listing["packages"]}
        assert pk[f"acme.reg-good-{tag}"]["trusted"] and pk[f"acme.reg-good-{tag}"]["can_install"]
        un = pk[f"acme.reg-untrusted-{tag}"]
        assert not un["trusted"] and not un["can_install"] and "not trusted" in un["reason"]

        body = {"key": f"acme.reg-good-{tag}", "accept_permissions": True}
        # install = skills.manage (as for signed package files)
        assert (await l2.post("/api/v1/skills/registry/install", json=body)).status_code == 403
        r = await adm.post(
            "/api/v1/skills/registry/install",
            json={"key": f"acme.reg-untrusted-{tag}", "accept_permissions": True},
        )
        assert r.status_code == 422 and r.json()["error"]["code"] == "untrusted_signer"
        r = await adm.post(
            "/api/v1/skills/registry/install",
            json={"key": f"acme.reg-tampered-{tag}", "accept_permissions": True},
        )
        assert r.status_code == 422 and "sha256" in r.json()["error"]["message"]
        r = await adm.post(
            "/api/v1/skills/registry/install",
            json={"key": f"acme.reg-offhost-{tag}", "accept_permissions": True},
        )
        assert r.status_code == 422 and "own host" in r.json()["error"]["message"]
        r = await adm.post("/api/v1/skills/registry/install", json={"key": f"acme.reg-good-{tag}"})
        assert r.status_code == 422  # permissions not accepted

        review = await adm.post("/api/v1/skills/registry/inspect", json=body)
        assert review.status_code == 200 and review.json()["review"]["ok"]
        r = await adm.post("/api/v1/skills/registry/install", json=body)
        assert r.status_code == 201, r.text
        s = r.json()
        assert s["source"] == "signed" and s["signer_key_id"] == good["key_id"] and s["enabled"]
        listing = (await l2.get("/api/v1/skills/registry/packages")).json()
        assert {p["key"]: p for p in listing["packages"]}[body["key"]]["state"] == "installed"

        # clearing the URL disables the registry (no default registry exists)
        assert (await adm.put("/api/v1/skills/registry", json={"url": None})).json()["url"] is None
        assert (await l2.get("/api/v1/skills/registry/packages")).json() == {
            "configured": False,
            "url": None,
            "packages": [],
        }

    async with get_sessionmaker()() as db:
        acts = {
            a.action: a
            for a in (
                await db.scalars(
                    select(AuditLog).where(
                        AuditLog.action.in_(("skills.registry_configure", "skill.install_registry"))
                    )
                )
            ).all()
        }
        assert "skills.registry_configure" in acts
        inst = acts["skill.install_registry"]
        assert (
            inst.details["package_sha256"]
            == hashlib.sha256(files["/vexora/pkg/good.json"]).hexdigest()
        )
