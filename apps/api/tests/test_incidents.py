"""incident lifecycle, escalation, tasks, metrics, handover.

Alerts and investigations are SYNTHETIC TEST FIXTURES.
"""

from __future__ import annotations

from datetime import datetime

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert


async def test_incident_lifecycle_escalation_tasks_and_handover(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=2)
    async with get_sessionmaker()() as db:
        earliest = min([(await db.get(Alert, i)).event_time for i in ids])
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as ir,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(ir, await make_user("incident_responder"))
        await login(aud, await make_user("auditor"))

        inv = (
            await l2.post(
                "/api/v1/investigations",
                json={"title": "TEST INC source", "alert_ids": [str(i) for i in ids[:2]]},
            )
        ).json()

        # L1 raises the incident from an investigation plus one extra alert.
        r = await l1.post(
            "/api/v1/incidents",
            json={
                "title": "TEST suspected account compromise",
                "category": "account_compromise",
                "investigation_ids": [inv["id"]],
                "alert_ids": [str(ids[2])],
            },
        )
        assert r.status_code == 201, r.text
        inc = r.json()
        iid = inc["id"]
        assert inc["ref"].startswith("INC-") and inc["status"] == "new"
        assert inc["severity"] == "medium" and inc["priority"] == "P3"
        assert inc["links"] == {"investigation": 1, "alert": 1}
        assert datetime.fromisoformat(inc["detected_at"]) == earliest  # earliest evidence
        inv_detail = (await l2.get(f"/api/v1/investigations/{inv['id']}")).json()
        assert any(inc["ref"] in (e["body"] or "") for e in inv_detail["entries"])

        # L1 may escalate (ask for help) but not run the incident.
        assert (
            await l1.post(f"/api/v1/incidents/{iid}/status", json={"status": "acknowledged"})
        ).status_code == 403
        esc = await l1.post(
            f"/api/v1/incidents/{iid}/escalate", json={"level": 1, "reason": "needs L2 analysis"}
        )
        assert esc.json()["escalation_label"] == "L2"
        assert (
            await l1.post(
                f"/api/v1/incidents/{iid}/escalate", json={"level": 1, "reason": "again please"}
            )
        ).status_code == 409

        # Lifecycle moves forward; stage timestamps are recorded.
        a = (
            await l2.post(f"/api/v1/incidents/{iid}/status", json={"status": "acknowledged"})
        ).json()
        assert a["acknowledged_at"] and a["metrics"]["time_to_acknowledge"] >= 0
        c = (
            await l2.post(f"/api/v1/incidents/{iid}/status", json={"status": "containment"})
        ).json()
        assert c["contained_at"]
        assert (
            await l2.post(f"/api/v1/incidents/{iid}/status", json={"status": "acknowledged"})
        ).status_code == 409

        task = (
            await l2.post(
                f"/api/v1/incidents/{iid}/tasks",
                json={"title": "Disable the compromised account", "phase": "containment"},
            )
        ).json()
        assert (
            await l2.post(f"/api/v1/incidents/{iid}/status", json={"status": "closed"})
        ).status_code == 409
        blocked = await l2.post(
            f"/api/v1/incidents/{iid}/status", json={"status": "closed", "resolution": "resolved"}
        )
        assert blocked.status_code == 409 and "still open" in blocked.json()["error"]["message"]
        assert (
            await l2.patch(f"/api/v1/incidents/{iid}/tasks/{task['id']}", json={"status": "done"})
        ).status_code == 200

        # Assignment needs incidents.assign (IR has update but not assign).
        me = (await l2.get("/api/v1/auth/me")).json()["user"]["id"]
        assert (
            await ir.patch(f"/api/v1/incidents/{iid}", json={"assignee_id": me})
        ).status_code == 403
        assert (await l2.patch(f"/api/v1/incidents/{iid}", json={"assignee_id": me})).json()[
            "assignee"
        ]["id"] == me
        assert (
            await ir.post(
                f"/api/v1/incidents/{iid}/notes", json={"body": "TEST: account disabled at 10:02"}
            )
        ).status_code == 201

        closed = (
            await l2.post(
                f"/api/v1/incidents/{iid}/status",
                json={
                    "status": "closed",
                    "resolution": "resolved",
                    "lessons_learned": "TEST: enforce MFA",
                },
            )
        ).json()
        assert (
            closed["status"] == "closed"
            and closed["closed_at"]
            and closed["metrics"]["time_to_close"] >= 0
        )
        assert closed["recovered_at"]  # skipped stages count as reached at closing
        assert (
            await l2.post(f"/api/v1/incidents/{iid}/notes", json={"body": "late"})
        ).status_code == 409

        # Handover package from recorded data only.
        md = await aud.get(f"/api/v1/incidents/{iid}/handover")
        assert md.status_code == 200 and "attachment" in md.headers["content-disposition"]
        assert (
            inc["ref"] in md.text and "[x] (containment) Disable the compromised account" in md.text
        )
        assert "TEST: account disabled" in md.text and "## Lessons learned" in md.text
        assert md.text.count("| medium |") == 3
        js = (await aud.get(f"/api/v1/incidents/{iid}/handover", params={"format": "json"})).json()
        assert len(js["alerts"]) == 3 and js["investigations"][0]["ref"] == inv["ref"]

        reopened = (
            await l2.post(
                f"/api/v1/incidents/{iid}/status",
                json={"status": "acknowledged", "note": "new evidence"},
            )
        ).json()
        assert reopened["status"] == "acknowledged" and reopened["resolution"] is None

        found = (await aud.get("/api/v1/incidents", params={"q": inc["ref"]})).json()
        assert found["total"] == 1
        by_inv = (await aud.get("/api/v1/incidents", params={"investigation_id": inv["id"]})).json()
        assert [i["id"] for i in by_inv["items"]] == [iid]
        open_ = (
            await aud.get("/api/v1/incidents", params={"status": "open", "page_size": 200})
        ).json()
        assert iid in [i["id"] for i in open_["items"]]
        stats = (await aud.get("/api/v1/incidents/stats")).json()
        assert stats["open"] >= 1
        detail = (await aud.get(f"/api/v1/incidents/{iid}")).json()
        kinds = [e["kind"] for e in detail["entries"]]
        assert {
            "created",
            "linked",
            "escalation",
            "status_change",
            "task_added",
            "task_status",
            "assignment",
            "note",
        } <= set(kinds)
        logs = (await aud.get("/api/v1/audit/logs", params={"category": "incidents"})).text
        assert (
            "incident.create" in logs
            and "incident.escalate" in logs
            and "incident.handover_export" in logs
        )


async def test_incident_response_actions_are_grouped_and_capped(app) -> None:  # type: ignore[no-untyped-def]
    """A retried action must not hide the others or make the incident page unbounded."""
    import uuid
    from datetime import timedelta

    from sqlalchemy import delete

    from vexora.automation.response.models import ResponseAction
    from vexora.db.base import utcnow
    from vexora.soc_operations.incidents.router import RESPONSE_ATTEMPTS_SHOWN

    _, ids = await make_run_with_alerts(n_related=1)
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as ir:
        await login(ir, await make_user("incident_responder"))
        inc = (
            await ir.post(
                "/api/v1/incidents", json={"title": "TEST INC actions", "alert_ids": [str(ids[0])]}
            )
        ).json()
        now = utcnow()

        def act(cap: str, status: str, minutes: int) -> ResponseAction:
            return ResponseAction(
                id=uuid.uuid4(),
                capability=cap,
                connector_name="TEST FW",
                vendor="fortinet",
                target_type="ip",
                target="45.33.32.9",
                params={},
                plan={},
                plan_sha256="a" * 64,
                dedupe_key=uuid.uuid4().hex,
                status=status,
                reason="TEST",
                alert_id=ids[0],
                requested_by_label="test",
                created_at=now - timedelta(minutes=minutes),
            )

        rows = [act("network.block_ip", "succeeded", 600)]
        rows += [
            act("network.unblock_ip", "failed", m) for m in range(RESPONSE_ATTEMPTS_SHOWN + 15)
        ]
        async with get_sessionmaker()() as db:
            db.add_all(rows)
            await db.commit()
        try:
            d = (await ir.get(f"/api/v1/incidents/{inc['id']}")).json()
            assert set(d["kill_chain"]) >= {"steps", "follows_kill_chain_order", "note"}
            assert d["response_actions_total"] == len(rows)
            shown = [a["capability"] for a in d["response_actions"]]
            assert shown.count("network.unblock_ip") == RESPONSE_ATTEMPTS_SHOWN
            assert "network.block_ip" in shown  # not buried by the retries
            groups = {g["capability"]: g["by_status"] for g in d["response_action_groups"]}
            assert groups == {
                "network.block_ip": {"succeeded": 1},
                "network.unblock_ip": {"failed": RESPONSE_ATTEMPTS_SHOWN + 15},
            }
        finally:
            async with get_sessionmaker()() as db:
                await db.execute(delete(ResponseAction).where(ResponseAction.alert_id == ids[0]))
                await db.commit()
