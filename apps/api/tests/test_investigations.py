"""investigations workspace, alert side effects, queued AI analysis and copilot.

Alerts are SYNTHETIC TEST FIXTURES; model answers come from a scripted fake
provider (see tests/test_ai.py). No real model is called.
"""

from __future__ import annotations

import uuid
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider, make_run_with_alerts  # noqa: F401
from vexora.ai_intelligence.llm.models import AIProvider
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.investigations import analysis
from vexora.soc_operations.investigations.models import InvestigationAnalysis

REPORT = {
    "assessment": "suspicious_activity",
    "confidence": "medium",
    "verdict": "inconclusive",
    "verdict_rationale": "TEST fixture rationale [A1].",
    "summary": "Failures on <HOST_1> for <USER_1> then a success.",
    "timeline": [
        {"time": "t", "evidence_id": "A1", "description": "failures"},
        {"time": "t", "evidence_id": "A99", "description": "invented"},
    ],
    "findings": [
        {"statement": "success after failures", "evidence_ids": ["A1", "A2"], "label": "correlated"}
    ],
    "hypotheses": [],
    "suggested_mitre_techniques": ["T1110"],
    "missing_evidence": [],
    "recommended_next_steps": ["Confirm the login with the account owner"],
}


async def drain() -> list[str]:
    """Act as the worker for queued investigation AI work."""
    results = []
    async with get_sessionmaker()() as db:
        ids = await analysis.claim(db, 10)
    for i in ids:
        results.append(await analysis.execute(i))
    return results


async def clients(app) -> tuple[AsyncClient, ...]:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    return tuple(AsyncClient(transport=t, base_url="http://testserver") for _ in range(4))


async def test_lifecycle_rbac_and_alert_side_effects(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=2)
    a0, a1, a2 = (str(i) for i in ids)
    l1, l2, hunter, aud = await clients(app)
    async with l1, l2, hunter, aud:
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(hunter, await make_user("threat_hunter"))
        await login(aud, await make_user("auditor"))
        body = {"title": "TEST brute force on host", "alert_ids": [a0, a1]}
        assert (await l1.post("/api/v1/investigations", json=body)).status_code == 403
        r = await l2.post("/api/v1/investigations", json=body)
        assert r.status_code == 201, r.text
        inv = r.json()
        iid = inv["id"]
        assert inv["ref"].startswith("INV-") and inv["alert_count"] == 2 and inv["status"] == "open"
        assert inv["severity"] == "medium" and inv["assignee"]["email"].endswith(
            "test.vexora.invalid"
        )
        async with get_sessionmaker()() as db:
            alerts = {
                str(a.id): a
                for a in (await db.scalars(select(Alert).where(Alert.id.in_(ids)))).all()
            }
            assert alerts[a0].status == "investigating" and inv["ref"] in alerts[a0].status_reason
            assert alerts[a2].status == "new"

        # L1 can read but not change; adding the same alert twice is a no-op.
        assert (await l1.get(f"/api/v1/investigations/{iid}")).status_code == 200
        assert (
            await l1.post(f"/api/v1/investigations/{iid}/notes", json={"body": "x"})
        ).status_code == 403
        added = await l2.post(f"/api/v1/investigations/{iid}/alerts", json={"alert_ids": [a1, a2]})
        assert added.json() == {"added": 1}
        assert (await l2.delete(f"/api/v1/investigations/{iid}/alerts/{a1}")).status_code == 204
        note = await l2.post(
            f"/api/v1/investigations/{iid}/notes", json={"body": "TEST: checked VPN logs"}
        )
        assert note.status_code == 201
        detail = (await l2.get(f"/api/v1/investigations/{iid}")).json()
        assert detail["status"] == "in_progress" and {a["id"] for a in detail["alerts"]} == {a0, a2}
        kinds = [e["kind"] for e in detail["entries"]]
        assert kinds[:4] == ["created", "alert_added", "alert_removed", "note"]
        assert any(e["type"] == "host" for e in detail["entities"])

        # Closing requires a conclusion first; applying to alerts needs alerts.close.
        assert (
            await l2.patch(f"/api/v1/investigations/{iid}", json={"status": "closed"})
        ).status_code == 409
        concl = {
            "verdict": "false_positive",
            "conclusion": "TEST: authorised penetration test",
            "apply_to_alerts": True,
        }
        assert (
            await hunter.post(f"/api/v1/investigations/{iid}/conclude", json=concl)
        ).status_code == 403
        done = await l2.post(f"/api/v1/investigations/{iid}/conclude", json=concl)
        assert done.status_code == 200 and done.json()["verdict"] == "false_positive"
        async with get_sessionmaker()() as db:
            for aid in (ids[0], ids[2]):
                a = await db.get(Alert, aid)
                assert a.status == "false_positive" and "concluded" in a.status_reason
        assert (await l2.patch(f"/api/v1/investigations/{iid}", json={"status": "closed"})).json()[
            "status"
        ] == "closed"
        assert (
            await l2.post(f"/api/v1/investigations/{iid}/notes", json={"body": "late"})
        ).status_code == 409
        reopened = await l2.patch(
            f"/api/v1/investigations/{iid}",
            json={"status": "in_progress", "reason": "new evidence"},
        )
        assert reopened.json()["status"] == "in_progress"

        found = (await aud.get("/api/v1/investigations", params={"alert_id": a0})).json()
        assert [i["id"] for i in found["items"]] == [iid]
        by_ref = (await aud.get("/api/v1/investigations", params={"q": inv["ref"]})).json()
        assert by_ref["total"] == 1
        logs = (await aud.get("/api/v1/audit/logs", params={"category": "investigations"})).text
        assert "investigation.create" in logs and "investigation.conclude" in logs


async def test_ai_analysis_and_copilot_are_queued_validated_and_masked(  # type: ignore[no-untyped-def]
    app,
    active_provider,  # noqa: F811  (pytest fixture imported from tests.test_ai)
) -> None:
    _, ids = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        host = (await db.get(Alert, ids[0])).asset
    l1, l2, _, _ = await clients(app)
    async with l1, l2:
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        iid = (
            await l2.post(
                "/api/v1/investigations",
                json={"title": "TEST AI", "alert_ids": [str(i) for i in ids]},
            )
        ).json()["id"]
        assert (await l1.post(f"/api/v1/investigations/{iid}/analyses")).status_code == 403

        fake = FakeProvider(
            [
                REPORT,
                {
                    "answer": "<HOST_1> shows failures then a success.",
                    "evidence_ids": ["A1", "A7"],
                    "confidence": "medium",
                    "limitations": [],
                    "follow_up_questions": ["Was MFA used?"],
                },
            ]
        )
        active_provider["fake"] = fake
        r = await l2.post(f"/api/v1/investigations/{iid}/analyses")
        assert r.status_code == 202 and r.json()["status"] == "queued"
        q = await l2.post(
            f"/api/v1/investigations/{iid}/copilot", json={"question": f"Why is {host} involved?"}
        )
        assert q.status_code == 202
        assert await drain() == ["succeeded", "succeeded"]

        # The analyst's question is pseudonymised like the evidence.
        prompt = fake.calls[1]["messages"][0]["content"]
        assert host not in prompt and "Analyst question:" in prompt

        d = (await l2.get(f"/api/v1/investigations/{iid}")).json()
        ai = next(e for e in d["entries"] if e["kind"] == "ai_analysis")
        assert [t["evidence_id"] for t in ai["data"]["report"]["timeline"]] == ["A1"]
        assert any("A99" in n for n in ai["data"]["validation"])
        answer = next(e for e in d["entries"] if e["kind"] == "copilot_answer")
        assert host in answer["body"]  # placeholder restored
        assert answer["data"]["evidence_ids"] == ["A1"] and answer["data"]["validation"]
        assert [j["status"] for j in d["ai_jobs"]] == ["succeeded", "succeeded"]


async def test_ai_work_fails_honestly_without_provider_and_is_rate_limited(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await db.execute(update(AIProvider).values(active=False))
        await db.commit()
    _, ids = await make_run_with_alerts(n_related=0)
    _, l2, _, _ = await clients(app)
    async with l2:
        await login(l2, await make_user("soc_analyst_l2"))
        iid = (
            await l2.post(
                "/api/v1/investigations",
                json={"title": "TEST no model", "alert_ids": [str(ids[0])]},
            )
        ).json()["id"]
        for _ in range(3):
            assert (await l2.post(f"/api/v1/investigations/{iid}/analyses")).status_code == 202
        assert (await l2.post(f"/api/v1/investigations/{iid}/analyses")).status_code == 409
        assert set(await drain()) == {"failed"}
        async with get_sessionmaker()() as db:
            jobs: list[Any] = (
                await db.scalars(
                    select(InvestigationAnalysis).where(
                        InvestigationAnalysis.investigation_id == uuid.UUID(iid)
                    )
                )
            ).all()
            assert all("No active AI provider" in (j.error or "") for j in jobs)
