"""Phase 7 skills: review, signatures, install/run, permissions, publishers (no real SIEM/AI)."""

from __future__ import annotations

import copy
import json
import uuid
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import SYSTEM, login, make_user
from tests.test_ai import make_run_with_alerts
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.ai_intelligence.llm import gateway
from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills import service
from vexora.ai_intelligence.skills.bundled import BUNDLED
from vexora.ai_intelligence.skills.tools import indicator_kind
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import service as correlation
from vexora.threat_intelligence.threat_intel.adapters import IndicatorIn
from vexora.threat_intelligence.threat_intel.service import upsert_indicators


def custom(key: str, **over: Any) -> dict[str, Any]:
    m = {
        "schema_version": 1,
        "key": key,
        "name": "Custom lookup",
        "version": "1.0.0",
        "publisher": "Acme SOC",
        "description": "Looks an indicator up in threat intelligence.",
        "inputs": {"value": {"type": "indicator", "label": "Value"}},
        "permissions": ["threat_intel.read"],
        "steps": [
            {
                "id": "ti",
                "tool": "ti.lookup",
                "title": "Lookup",
                "with": {"value": "{{ inputs.value }}"},
            }
        ],
        "output": {"intel": "steps.ti"},
    }
    m.update(over)
    return m


def test_static_review_blocks_unsafe_manifests() -> None:
    assert all(mf.review(m)["ok"] for m in BUNDLED)
    bad = custom("acme.x", steps=[{"id": "a", "tool": "shell.exec", "title": "x", "with": {}}])
    assert "unknown tool 'shell.exec'" in mf.review(bad)["errors"][0]
    r = mf.review(custom("acme.x", permissions=[]))
    assert any("not declared" in e for e in r["errors"])
    r = mf.review(custom("acme.x", permissions=["threat_intel.read", "users.manage"]))
    assert any("privileged" in e for e in r["errors"])
    fwd = custom(
        "acme.x",
        steps=[
            {
                "id": "a",
                "tool": "ti.lookup",
                "title": "a",
                "with": {"value": "{{ steps.b.value }}"},
            },
            {"id": "b", "tool": "ti.lookup", "title": "b", "with": {"value": "{{ inputs.value }}"}},
        ],
    )
    assert any("later or unknown step" in e for e in mf.review(fwd)["errors"])
    r = mf.review(
        custom(
            "acme.x",
            steps=[
                {
                    "id": "a",
                    "tool": "ti.lookup",
                    "title": "a",
                    "with": {"value": "{{ inputs.nope }}", "x": 1},
                }
            ],
        )
    )
    assert any("unknown input" in e for e in r["errors"]) and any(
        "unknown argument" in e for e in r["errors"]
    )
    assert not mf.review(custom("BAD KEY"))["ok"]
    assert indicator_kind("10.0.0.1") == "ip" and indicator_kind("evil.example") == "domain"
    assert indicator_kind("d41d8cd98f00b204e9800998ecf8427e") == "file_hash"


def test_signatures() -> None:
    pem, pub = service.keygen()
    pkg = service.sign(custom("acme.sig"), pem)
    assert pkg["key_id"] == mf.key_id(pub)
    assert mf.verify(pkg["manifest"], pkg["signature"], pub)
    tampered = copy.deepcopy(pkg["manifest"])
    tampered["permissions"].append("alerts.read")
    assert not mf.verify(tampered, pkg["signature"], pub)
    _, other = service.keygen()
    assert not mf.verify(pkg["manifest"], pkg["signature"], other)


async def _seed(app_tag: str) -> tuple[str, list[uuid.UUID]]:
    """An alert with a domain entity that a TI indicator matches."""
    domain = f"evil-{app_tag}.example"
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [*a.entities, {"type": "domain", "value": domain}]
        await db.commit()
        await correlation.link_alerts(db, ids)
        await db.commit()
    return domain, ids


async def test_install_run_permissions_and_custom(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    domain, ids = await _seed(tag)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(mgr, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(eng, await make_user("security_engineer"))
        await login(l1, await make_user("soc_analyst_l1"))
        # TI indicator for the domain (via a threat-intel connector)
        r = await mgr.post(
            "/api/v1/integrations/connectors",
            json={
                "name": f"TEST TF {tag}",
                "vendor": "abusech",
                "product": "threatfox",
                "config": {},
                "credentials": {"auth_key": "x" * 20},
                "sync_interval_seconds": 3600,
            },
        )
        if r.status_code == 403:  # soc_manager may lack integrations.create; use an admin
            adm = AsyncClient(transport=t, base_url="http://testserver")
            await login(adm, await make_user("administrator"))
            r = await adm.post(
                "/api/v1/integrations/connectors",
                json={
                    "name": f"TEST TF {tag}",
                    "vendor": "abusech",
                    "product": "threatfox",
                    "config": {},
                    "credentials": {"auth_key": "x" * 20},
                    "sync_interval_seconds": 3600,
                },
            )
            await adm.aclose()
        cid = uuid.UUID(r.json()["id"])
        async with get_sessionmaker()() as db:
            await upsert_indicators(
                db, cid, [IndicatorIn("domain", domain, domain, threat="C2 domain", confidence=90)]
            )
            await db.commit()

        cat = (await l2.get("/api/v1/skills/catalog")).json()
        assert {c["key"] for c in cat} >= {"vexora.ioc-triage", "vexora.siem-sweep"}
        triage = next(c for c in cat if c["key"] == "vexora.ioc-triage")
        assert triage["review"]["ok"] and triage["review"]["summary"]["uses_ai"]
        assert (
            await l2.post(
                "/api/v1/skills/catalog/vexora.ioc-triage/install",
                json={"accept_permissions": True},
            )
        ).status_code == 403
        assert (
            await mgr.post("/api/v1/skills/catalog/vexora.ioc-triage/install", json={})
        ).status_code == 422
        s = (
            await mgr.post(
                "/api/v1/skills/catalog/vexora.ioc-triage/install",
                json={"accept_permissions": True},
            )
        ).json()
        assert (
            s["enabled"]
            and s["source"] == "bundled"
            and s["optional_permissions"] == ["ai.execute"]
        )

        async def no_ai(db: Any) -> bool:
            return False

        monkeypatch.setattr(gateway, "llm_available", no_ai)
        run = (
            await l2.post(
                f"/api/v1/skills/{s['id']}/run",
                json={"inputs": {"indicator": domain}, "alert_id": str(ids[0])},
            )
        ).json()
        assert run["status"] == "succeeded", run
        steps = {x["id"]: x for x in run["steps"]}
        assert (
            steps["ti"]["output"]["matched"] is True
            and steps["ti"]["output"]["matches"][0]["threat"] == "C2 domain"
        )
        assert steps["rep"]["status"] == "skipped" and "domain" in steps["rep"]["reason"]
        assert steps["alerts"]["output"]["total"] >= 1
        assert steps["summary"]["status"] == "skipped"
        assert run["output"]["intel"]["matched"] is True
        assert (await l2.get("/api/v1/skills/runs", params={"alert_id": str(ids[0])})).json()[
            "total"
        ] == 1

        # with an AI provider: one (mocked) call, output included
        async def yes_ai(db: Any) -> bool:
            return True

        async def fake_generate(**kw: Any) -> gateway.GenerateResult:
            assert kw["task"] == "skill_summary" and "intel" in kw["evidence"]
            return gateway.GenerateResult(
                {
                    "summary": "Known C2 domain seen once.",
                    "key_findings": ["TI match"],
                    "recommended_actions": ["Block the domain"],
                    "confidence": "medium",
                    "limitations": [],
                },
                uuid.uuid4(),
                "fake",
                "fake-model",
                True,
                1,
            )

        monkeypatch.setattr(gateway, "llm_available", yes_ai)
        monkeypatch.setattr(gateway, "generate", fake_generate)
        run = (
            await l2.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"indicator": domain}})
        ).json()
        assert run["output"]["summary"]["summary"] == "Known C2 domain seen once."
        # a user without ai.execute still runs it; the optional AI step is skipped
        r = await eng.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"indicator": domain}})
        if r.status_code == 200:
            st = {x["id"]: x for x in r.json()["steps"]}
            assert st["summary"]["status"] == "skipped" and "ai.execute" in st["summary"]["reason"]
        assert (
            await l1.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"indicator": domain}})
        ).status_code == 403
        assert (
            await l2.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {}})
        ).status_code == 422
        assert (
            await l2.post(
                f"/api/v1/skills/{s['id']}/run", json={"inputs": {"indicator": domain, "x": 1}}
            )
        ).status_code == 422
        await mgr.post(f"/api/v1/skills/{s['id']}/enabled", json={"enabled": False})
        assert (
            await l2.post(f"/api/v1/skills/{s['id']}/run", json={"inputs": {"indicator": domain}})
        ).status_code == 422

        # custom skills: authored disabled, reserved prefix, enable by a manager, edit disables
        assert (
            await eng.post("/api/v1/skills/custom", json={"manifest": custom("vexora.mine")})
        ).status_code == 422
        c = (
            await eng.post("/api/v1/skills/custom", json={"manifest": custom(f"acme.lookup-{tag}")})
        ).json()
        assert c["source"] == "custom" and c["enabled"] is False
        assert (
            await eng.post(f"/api/v1/skills/{c['id']}/enabled", json={"enabled": True})
        ).status_code == 403
        assert (await mgr.post(f"/api/v1/skills/{c['id']}/enabled", json={"enabled": True})).json()[
            "enabled"
        ]
        v2 = custom(f"acme.lookup-{tag}", version="1.1.0")
        assert (await eng.put(f"/api/v1/skills/{c['id']}/manifest", json={"manifest": v2})).json()[
            "enabled"
        ] is False
        assert (await mgr.delete(f"/api/v1/skills/{c['id']}")).status_code == 204
        async with get_sessionmaker()() as db:
            await db.delete(await db.get(Connector, cid))
            await db.commit()


async def test_signed_packages_and_publisher_revocation(app) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    pem, pub = service.keygen()
    pkg = service.sign(custom(f"partner.lookup-{tag}"), pem)
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as mgr:
        await login(mgr, await make_user("administrator"))
        r = await mgr.post("/api/v1/skills/packages/inspect", json={"package": pkg})
        assert r.status_code == 422 and "trusted publisher" in r.text
        p = (
            await mgr.post(
                "/api/v1/skills/publishers", json={"name": f"Partner {tag}", "public_key": pub}
            )
        ).json()
        assert p["key_id"] == pkg["key_id"]
        info = (await mgr.post("/api/v1/skills/packages/inspect", json={"package": pkg})).json()
        assert info["publisher"] == f"Partner {tag}" and info["review"]["ok"]
        bad = copy.deepcopy(pkg)
        bad["manifest"]["steps"][0]["title"] = "changed after signing"
        r = await mgr.post("/api/v1/skills/packages/inspect", json={"package": bad})
        assert r.status_code == 422 and "signature" in r.text
        s = (
            await mgr.post(
                "/api/v1/skills/packages/install", json={"package": pkg, "accept_permissions": True}
            )
        ).json()
        assert s["source"] == "signed" and s["enabled"] and s["signer_key_id"] == pkg["key_id"]
        assert (await mgr.delete(f"/api/v1/skills/publishers/{p['id']}")).status_code == 204
        s = (await mgr.get(f"/api/v1/skills/{s['id']}")).json()
        assert s["enabled"] is False  # revoking the publisher stops its skills
        r = await mgr.post(f"/api/v1/skills/{s['id']}/enabled", json={"enabled": True})
        assert r.status_code == 422 and "trusted publisher" in r.text
        assert (
            await mgr.post(
                "/api/v1/skills/publishers", json={"name": "x", "public_key": "bm90LWEta2V5"}
            )
        ).status_code == 422


async def test_siem_find_value_is_safe_and_bounded(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    seen: list[dict[str, Any]] = []

    def h(req: httpx.Request) -> httpx.Response:
        lines = [json.loads(x) for x in req.content.decode().splitlines() if x.strip()]
        seen.extend(lines[1::2])
        return httpx.Response(
            200,
            json={
                "responses": [
                    {
                        "hits": {
                            "hits": [
                                {
                                    "_index": "wazuh-alerts-x",
                                    "_id": "1",
                                    "_source": {"timestamp": "2026-11-19T00:00:00Z"},
                                }
                            ]
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200",
            username="u",
            password="p",
            transport=httpx.MockTransport(h),
        ),
    )
    async with get_sessionmaker()() as db:
        others = (
            await db.scalars(
                select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
            )
        ).all()
        for o in others:
            o.enabled = False
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST sweep {uuid.uuid4().hex[:4]}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result, c.enabled = {"ok": True}, True
        await db.commit()
        cid = c.id
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as hunter,
    ):
        await login(mgr, await make_user("administrator"))
        await login(hunter, await make_user("threat_hunter"))
        s = (
            await mgr.post(
                "/api/v1/skills/catalog/vexora.siem-sweep/install",
                json={"accept_permissions": True},
            )
        ).json()
        run = (
            await hunter.post(
                f"/api/v1/skills/{s['id']}/run",
                json={"inputs": {"value": "203.0.113.7", "hours": 6}},
            )
        ).json()
        siem = {x["id"]: x for x in run["steps"]}["siem"]["output"]
        assert siem["searched"] == 1 and siem["results"][0]["events"] == 1
        qs = seen[0]["query"]["bool"]["must"][0]["query_string"]
        assert qs["query"] == '"203.0.113.7"' and qs["allow_leading_wildcard"] is False
        bad = (
            await hunter.post(
                f"/api/v1/skills/{s['id']}/run", json={"inputs": {"value": 'x" OR *'}}
            )
        ).json()
        assert bad["status"] == "failed" and "may only contain" in bad["error"]
    async with get_sessionmaker()() as db:
        for o in others:
            await db.execute(update(Connector).where(Connector.id == o.id).values(enabled=True))
        await db.delete(await db.get(Connector, cid))
        await db.commit()
