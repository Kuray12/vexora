"""Alert workflow: statuses, automatic triage transition, RBAC, bulk updates, context.

Alerts are SYNTHETIC TEST FIXTURES created directly in the database.
"""

from __future__ import annotations

import uuid

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from tests.test_orchestration import drive
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert


async def test_completed_triage_marks_alert_triaged() -> None:
    run_id, ids = await make_run_with_alerts(n_related=1)
    await drive(run_id)  # real engine; no AI provider active → rule-based triage
    async with get_sessionmaker()() as db:
        primary, related = await db.get(Alert, ids[0]), await db.get(Alert, ids[1])
        assert primary.status == "triaged" and primary.status_updated_by_id is None
        assert primary.status_reason.startswith("automatic: triage completed")
        assert related.status == "new"  # not part of this run


async def test_status_rbac_reasons_bulk_filters_and_context(app) -> None:  # type: ignore[no-untyped-def]
    run_id, ids = await make_run_with_alerts(n_related=2)
    await drive(run_id)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(aud, await make_user("auditor"))
        a0, a1, a2 = (str(i) for i in ids)

        # L1 can move an alert into investigation but cannot close it.
        r = await l1.patch(f"/api/v1/alerts/{a0}/status", json={"status": "investigating"})
        assert r.status_code == 200 and r.json()["status"] == "investigating"
        assert (
            await l1.patch(f"/api/v1/alerts/{a0}/status", json={"status": "resolved"})
        ).status_code == 403
        assert (
            await aud.patch(f"/api/v1/alerts/{a0}/status", json={"status": "triaged"})
        ).status_code == 403

        # False positive needs a justification.
        bad = await l2.patch(f"/api/v1/alerts/{a1}/status", json={"status": "false_positive"})
        assert bad.status_code == 422
        fp = await l2.patch(
            f"/api/v1/alerts/{a1}/status",
            json={"status": "false_positive", "reason": "TEST: scheduled vulnerability scan"},
        )
        assert (
            fp.status_code == 200
            and fp.json()["status_reason"] == "TEST: scheduled vulnerability scan"
        )
        # Reopening a closed alert also needs alerts.close.
        assert (
            await l1.patch(f"/api/v1/alerts/{a1}/status", json={"status": "investigating"})
        ).status_code == 403

        bulk = await l2.post("/api/v1/alerts/status", json={"ids": [a0, a2], "status": "resolved"})
        assert bulk.status_code == 200 and bulk.json()["updated"] == 2
        assert (
            await l1.post("/api/v1/alerts/status", json={"ids": [a0], "status": "new"})
        ).status_code == 403
        missing = await l2.post(
            "/api/v1/alerts/status", json={"ids": [str(uuid.uuid4())], "status": "triaged"}
        )
        assert missing.status_code == 404

        mine = {a0, a1, a2}
        resolved = (
            await l1.get("/api/v1/alerts", params={"status": "resolved", "page_size": 200})
        ).json()
        assert {a["id"] for a in resolved["items"]} & mine == {a0, a2}
        unresolved = (
            await l1.get("/api/v1/alerts", params={"status": "unresolved", "page_size": 200})
        ).json()
        assert not {a["id"] for a in unresolved["items"]} & mine

        stats = (await l1.get("/api/v1/alerts/stats", params={"hours": 0})).json()
        assert set(stats["by_status"]) == {
            "new",
            "investigating",
            "triaged",
            "resolved",
            "false_positive",
        }
        assert stats["unresolved"] == sum(
            stats["by_status"][s] for s in ("new", "investigating", "triaged")
        )

        ctx = (await l1.get(f"/api/v1/alerts/{a0}/context")).json()
        assert ctx["triage"]["assessment"] in ("needs_investigation", "low_priority_review")
        assert ctx["triage"]["ai_used"] is False and ctx["triage"]["recommended_next_steps"]
        assert {r["id"] for r in ctx["related"]} >= {a1, a2}
        assert all(r["shared_entities"] for r in ctx["related"])
        listed = (
            await l1.get(
                "/api/v1/alerts", params={"q": "TEST FIXTURE sshd brute", "page_size": 200}
            )
        ).json()
        assert any(
            a["triage"] and a["triage"]["assessment"] for a in listed["items"] if a["id"] == a0
        )

        logs = (await aud.get("/api/v1/audit/logs", params={"category": "alerts"})).json()
        actions = [e["action"] for e in logs["items"]]
        assert actions.count("alert.status_change") >= 3
