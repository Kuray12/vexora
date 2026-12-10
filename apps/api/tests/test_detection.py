"""Detection engineering: Sigma validation, four-eyes lifecycle, backtest, export, AI draft."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient

from tests.conftest import SYSTEM, login, make_user
from tests.test_ai import make_run_with_alerts
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.ai_intelligence.llm import gateway
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.detection import sigma


def rule(
    title: str = "Whoami privilege discovery", technique: str = "t1033", extra: str = ""
) -> str:
    return f"""title: {title}
id: {uuid.uuid4()}
status: experimental
description: Detects whoami /priv
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\whoami.exe'
        CommandLine|contains: '/priv'
    condition: selection
falsepositives:
    - Administrators
level: medium
tags:
    - attack.discovery
    - attack.{technique}
{extra}"""


def test_sigma_validation_and_conversion() -> None:
    ok = sigma.validate(rule())
    assert ok.ok and ok.errors == [] and ok.warnings == []
    assert ok.meta["techniques"] == ["T1033"] and ok.meta["tactics"] == ["discovery"]
    assert ok.meta["logsource"] == {"product": "windows", "category": "process_creation"}
    bad_cond = sigma.validate(rule().replace("condition: selection", "condition: nope"))
    assert not bad_cond.ok and "nope" in bad_cond.errors[0]
    assert not sigma.validate("title: x\n").ok
    assert not sigma.validate("::: not yaml [").ok
    assert not sigma.validate("- a list\n- not a rule\n").ok
    warn = sigma.validate(rule().replace("    - attack.t1033\n", ""))
    assert warn.ok and any("ATT&CK" in w for w in warn.warnings)
    q, notes = sigma.convert(rule(), "wazuh")
    assert "data.win.eventdata.image" in q and "data.win.eventdata.commandLine" in q
    assert any("Log source conditions" in n for n in notes)
    q2, _ = sigma.convert(rule(), "elastic")
    assert "process." in q2
    linux = rule().replace("product: windows", "product: macos")
    _, notes3 = sigma.convert(linux, "wazuh")
    assert any("No Wazuh field mapping" in n for n in notes3)


async def test_four_eyes_lifecycle_export_and_rbac(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as mgr,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(mgr, await make_user("soc_manager"))
        await login(l1, await make_user("soc_analyst_l2"))  # reader: detection.read only
        title = f"TEST rule {uuid.uuid4().hex[:6]}"
        assert (
            await l1.post("/api/v1/detection/rules", json={"content": rule(title)})
        ).status_code == 403
        v = (await l1.post("/api/v1/detection/rules/validate", json={"content": rule()})).json()
        assert v["ok"] is True

        bad = (
            await eng.post(
                "/api/v1/detection/rules",
                json={"content": rule(title).replace("condition: selection", "condition: x")},
            )
        ).json()
        assert bad["valid"] is False and bad["status"] == "draft"
        r = await eng.post(
            f"/api/v1/detection/rules/{bad['id']}/transition", json={"action": "submit"}
        )
        assert r.status_code == 409  # invalid rules cannot be submitted

        created = (await eng.post("/api/v1/detection/rules", json={"content": rule(title)})).json()
        rid = created["id"]
        assert (
            created["title"] == title
            and created["techniques"] == ["T1033"]
            and created["version"] == 1
        )
        # Review gate: fixtures are required (one must fire the rule, all must pass).
        r = await eng.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "submit"})
        assert r.status_code == 409 and "fixture" in r.text
        bad_fx = [{"name": "wrong", "expect": "match", "event": {"Image": "C:\\\\x\\\\cmd.exe"}}]
        res = (await eng.put(f"/api/v1/detection/rules/{rid}/tests", json={"tests": bad_fx})).json()
        assert res["test_results"][0]["passed"] is False
        r = await eng.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "submit"})
        assert r.status_code == 409 and "wrong" in r.text
        good_fx = [
            {
                "name": "whoami /priv fires",
                "expect": "match",
                "event": {
                    "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe",
                    "CommandLine": "whoami /priv",
                },
            },
            {
                "name": "plain whoami does not",
                "expect": "no_match",
                "event": {
                    "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe",
                    "CommandLine": "whoami",
                },
            },
        ]
        res = (
            await eng.put(f"/api/v1/detection/rules/{rid}/tests", json={"tests": good_fx})
        ).json()
        assert all(t["passed"] for t in res["test_results"]), res["test_results"]
        assert (
            await eng.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "submit"})
        ).json()["status"] == "review"
        r = await eng.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "approve"})
        assert r.status_code == 403  # engineer holds detection.approve, but is the author
        assert "Four-eyes" in r.text
        r = await mgr.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "reject"})
        assert r.status_code == 422  # a rejection needs a note
        approved = (
            await mgr.post(
                f"/api/v1/detection/rules/{rid}/transition",
                json={"action": "approve", "note": "LGTM"},
            )
        ).json()
        assert (
            approved["status"] == "approved"
            and approved["reviewed_by"]
            and approved["review_note"] == "LGTM"
        )
        assert [h["action"] for h in approved["history"]] == [
            "approve",
            "submit",
            "fixtures",
            "fixtures",
            "created",
        ]

        export = await l1.get("/api/v1/detection/export")
        assert export.status_code == 200 and title in export.text and bad["id"] not in export.text

        # Editing an approved rule sends it back to draft and drops the review.
        edited = (
            await eng.put(f"/api/v1/detection/rules/{rid}", json={"content": rule(title, "t1087")})
        ).json()
        assert (
            edited["status"] == "draft" and edited["version"] == 2 and edited["reviewed_by"] is None
        )
        assert edited["techniques"] == ["T1087"]
        assert title not in (await l1.get("/api/v1/detection/export")).text
        old = (await l1.get(f"/api/v1/detection/rules/{rid}/versions/1")).json()
        assert "attack.t1033" in old["content"]
        lst = (
            await l1.get("/api/v1/detection/rules", params={"q": title, "technique": "T1087"})
        ).json()
        assert [x["id"] for x in lst["items"]] == [rid]
        assert (
            await l1.post(f"/api/v1/detection/rules/{rid}/transition", json={"action": "submit"})
        ).status_code == 403


async def test_backtest_runs_converted_query_read_only(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    seen: list[dict[str, Any]] = []

    def h(req: httpx.Request) -> httpx.Response:
        assert req.method == "POST" and req.url.path.endswith("/_search")
        body = json.loads(req.content)
        seen.append(body)
        return httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_id": "1",
                            "_index": "wazuh-alerts-x",
                            "_source": {
                                "timestamp": "2026-11-19T00:00:00Z",
                                "rule": {"description": "whoami"},
                                "agent": {"name": "h1"},
                            },
                        }
                    ]
                }
            },
        )

    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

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
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST bt {uuid.uuid4().hex[:6]}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result = {"ok": True}
        await db.commit()
        cid = c.id
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as eng:
        await login(eng, await make_user("security_engineer"))
        rid = (await eng.post("/api/v1/detection/rules", json={"content": rule()})).json()["id"]
        res = (
            await eng.post(
                f"/api/v1/detection/rules/{rid}/backtest",
                json={"connector_id": str(cid), "hours": 48},
            )
        ).json()
        assert (
            res["hits"] == 1 and res["error"] is None and "data.win.eventdata.image" in res["query"]
        )
        qs = seen[0]["query"]["bool"]["must"][0]["query_string"]
        assert (
            qs["query"] == res["query"] and qs["allow_leading_wildcard"] is True
        )  # Sigma endswith/contains need it
        detail = (await eng.get(f"/api/v1/detection/rules/{rid}")).json()
        assert detail["last_backtest"]["hits"] == 1 and detail["backtest_hits"] == 1
    async with get_sessionmaker()() as db:
        await db.delete(await db.get(Connector, cid))
        await db.commit()


async def test_ai_draft_is_an_unreviewed_draft(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[dict[str, Any]] = []

    async def fake_generate(**kw: Any) -> gateway.GenerateResult:
        calls.append(kw)
        return gateway.GenerateResult(
            {
                "sigma_yaml": "```yaml\n" + rule("AI drafted") + "```",
                "rationale": "uses Image",
                "false_positives": ["admins"],
                "limitations": ["Sysmon needed"],
            },
            uuid.uuid4(),
            "fake",
            "fake-model",
            True,
            2,
        )

    monkeypatch.setattr(gateway, "generate", fake_generate)
    _, ids = await make_run_with_alerts(n_related=0)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as both,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(both, await make_user("security_engineer", "soc_analyst_l2"))
        r = await eng.post(
            "/api/v1/detection/rules/draft-from-alert", json={"alert_id": str(ids[0])}
        )
        assert r.status_code == 403  # needs ai.execute too
        d = (
            await both.post(
                "/api/v1/detection/rules/draft-from-alert", json={"alert_id": str(ids[0])}
            )
        ).json()
        assert d["origin"] == "ai" and d["status"] == "draft" and d["valid"] is True
        assert d["title"] == "AI drafted" and d["ai_notes"]["limitations"] == ["Sysmon needed"]
        assert d["origin_alert_id"] == str(ids[0])
        assert calls[0]["task"] == "detection_draft" and calls[0]["sensitive"]


async def test_self_approval_copy_and_delete(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as sa,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
    ):
        await login(sa, await make_user("super_admin"))
        await login(eng, await make_user("security_engineer"))
        fx = {
            "tests": [
                {
                    "name": "fires",
                    "expect": "match",
                    "event": {
                        "Image": "C:/w/whoami.exe".replace("/", "\\"),
                        "CommandLine": "whoami /priv",
                    },
                }
            ]
        }
        for client in (sa, eng):
            rid = (
                await client.post(
                    "/api/v1/detection/rules",
                    json={"content": rule(f"TEST own {uuid.uuid4().hex[:4]}")},
                )
            ).json()["id"]
            await client.put(f"/api/v1/detection/rules/{rid}/tests", json=fx)
            assert (
                await client.post(
                    f"/api/v1/detection/rules/{rid}/transition", json={"action": "submit"}
                )
            ).status_code == 200
            if client is eng:  # holds detection.approve but not approve_own: four-eyes applies
                r = await eng.post(
                    f"/api/v1/detection/rules/{rid}/transition",
                    json={"action": "approve", "note": "looks fine to me"},
                )
                assert r.status_code == 403 and "Four-eyes" in r.text
                continue
            r = await sa.post(
                f"/api/v1/detection/rules/{rid}/transition", json={"action": "approve"}
            )
            assert r.status_code == 422 and "justification" in r.text
            r = await sa.post(
                f"/api/v1/detection/rules/{rid}/transition",
                json={"action": "reject", "note": "x" * 12},
            )
            assert r.status_code == 403  # rejecting your own rule is not a thing
            ok = (
                await sa.post(
                    f"/api/v1/detection/rules/{rid}/transition",
                    json={"action": "approve", "note": "single-analyst team, reviewed backtest"},
                )
            ).json()
            assert ok["status"] == "approved" and ok["self_approved"] is True
            assert ok["review_note"].startswith("[self-approval]")
            assert ok["history"][0]["note"].startswith("[self-approval]")

            copied = await sa.post(f"/api/v1/detection/rules/{rid}/copy")
            assert copied.status_code == 201
            c = (await sa.get(f"/api/v1/detection/rules/{copied.json()['id']}")).json()
            assert c["status"] == "draft" and c["title"].startswith("Copy of TEST own")
            assert c["rule_uid"] != ok["rule_uid"] and len(c["tests"]) == 1
            assert [h["action"] for h in c["history"]][:2] == ["copied", "created"]

            assert (
                await sa.post(f"/api/v1/detection/rules/{rid}/enabled", json={"enabled": True})
            ).json()["enabled"]
            r = await sa.delete(f"/api/v1/detection/rules/{rid}")
            assert r.status_code == 409 and "Disable" in r.text
            await sa.post(f"/api/v1/detection/rules/{rid}/enabled", json={"enabled": False})
            assert (await sa.delete(f"/api/v1/detection/rules/{rid}")).status_code == 204
            assert (await sa.get(f"/api/v1/detection/rules/{rid}")).status_code == 404
            assert (
                await eng.delete(f"/api/v1/detection/rules/{copied.json()['id']}")
            ).status_code == 204
