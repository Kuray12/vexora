"""Incident detail / handover / links respect cross-object read permissions (audit F18, F19).

- response actions (and their totals) need a response.* permission, like /response/actions;
- linking an investigation, or seeing a linked one, needs investigation.read.
"""

from __future__ import annotations

import json
import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.automation.response.models import ResponseAction
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.investigations.models import InvestigationEntry

SECRET = f"V18-NOTE-{uuid.uuid4().hex[:8]}"


async def _action(alert_id: uuid.UUID) -> uuid.UUID:
    aid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            ResponseAction(
                id=aid,
                capability="network.block_ip",
                connector_id=None,
                connector_name="TEST fw",
                vendor="test",
                target_type="ip",
                target="203.0.113.77",
                params={},
                plan={"summary": "x", "calls": []},
                plan_sha256="0" * 64,
                dedupe_key=uuid.uuid4().hex,
                status="failed",
                reason="TEST reason",
                alert_id=alert_id,
                requested_by_label="tester",
                review_note=SECRET,
                error="TEST error",
            )
        )
        await db.commit()
    return aid


async def test_response_actions_hidden_without_response_permission(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=1)
    aid = await _action(ids[0])
    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as ir,
            AsyncClient(transport=t, base_url="http://testserver") as other,
        ):
            await login(ir, await make_user("incident_responder"))
            r = await ir.post(
                "/api/v1/incidents",
                json={"title": "TEST response gate", "alert_ids": [str(ids[0])]},
            )
            assert r.status_code == 201, r.text
            iid = r.json()["id"]

            d = (await ir.get(f"/api/v1/incidents/{iid}")).json()
            assert d["response_actions_restricted"] is False
            assert d["response_actions_total"] == 1
            assert d["response_actions"][0]["review_note"] == SECRET

            for role in ("threat_hunter", "auditor", "soc_analyst_l1"):
                await login(other, await make_user(role))
                assert (await other.get(f"/api/v1/response/actions/{aid}")).status_code == 403
                r = await other.get(f"/api/v1/incidents/{iid}")
                assert r.status_code == 200, (role, r.text)
                d = r.json()
                assert d["response_actions_restricted"] is True, role
                assert d["response_actions"] == [] and d["response_action_groups"] == []
                assert d["response_actions_total"] == 0
                assert SECRET not in r.text and "203.0.113.77" not in r.text
                h = await other.get(f"/api/v1/incidents/{iid}/handover?format=json")
                assert h.status_code == 200 and SECRET not in h.text
                assert json.loads(h.text)["response_actions_restricted"] is True
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(ResponseAction).where(ResponseAction.id == aid))
            await db.commit()


async def test_links_and_detail_need_investigation_read(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=1)
    conclusion = f"V20-CONCLUSION-{uuid.uuid4().hex[:8]}"
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as admin,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as inc_only,
    ):
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        role = (
            await admin.post(
                "/api/v1/roles",
                json={
                    "name": f"Incidents only {uuid.uuid4().hex[:6]}",
                    "permissions": ["incidents.read", "incidents.create", "incidents.update"],
                },
            )
        ).json()
        member = await make_user("viewer")
        r = await admin.put(f"/api/v1/users/{member.id}/roles", json={"role_ids": [role["id"]]})
        assert r.status_code == 200, r.text
        await login(inc_only, member)

        inv = (
            await l2.post(
                "/api/v1/investigations",
                json={"title": "TEST secret case", "alert_ids": [str(ids[0])]},
            )
        ).json()
        assert (await inc_only.get(f"/api/v1/investigations/{inv['id']}")).status_code == 403

        iid = (await inc_only.post("/api/v1/incidents", json={"title": "TEST links gate"})).json()[
            "id"
        ]
        r = await inc_only.post(
            f"/api/v1/incidents/{iid}/links", json={"investigation_ids": [inv["id"]]}
        )
        assert r.status_code == 403, r.text
        async with get_sessionmaker()() as db:
            notes = (
                await db.scalars(
                    select(InvestigationEntry).where(
                        InvestigationEntry.investigation_id == uuid.UUID(inv["id"])
                    )
                )
            ).all()
            assert not any("Linked to incident" in (e.body or "") for e in notes)
        # alerts alone can still be linked
        r = await inc_only.post(f"/api/v1/incidents/{iid}/links", json={"alert_ids": [str(ids[0])]})
        assert r.status_code == 200 and r.json() == {"added": 1}, r.text

        # an authorised analyst links it; the incidents-only role still cannot read it via the
        # incident detail or handover
        r = await l2.post(f"/api/v1/incidents/{iid}/links", json={"investigation_ids": [inv["id"]]})
        assert r.status_code == 200 and r.json() == {"added": 1}, r.text
        async with get_sessionmaker()() as db:
            from vexora.soc_operations.investigations.models import Investigation

            row = await db.get(Investigation, uuid.UUID(inv["id"]))
            assert row is not None
            row.conclusion = conclusion
            await db.commit()

        d = (await l2.get(f"/api/v1/incidents/{iid}")).json()
        assert d["investigations_restricted"] is False
        assert d["investigations"][0]["conclusion"] == conclusion

        r = await inc_only.get(f"/api/v1/incidents/{iid}")
        assert r.status_code == 200
        d = r.json()
        assert d["investigations_restricted"] is True and d["investigations"] == []
        assert conclusion not in r.text
        for fmt in ("json", "md"):
            h = await inc_only.get(f"/api/v1/incidents/{iid}/handover?format={fmt}")
            assert h.status_code == 200 and conclusion not in h.text
        assert "Restricted" in (await inc_only.get(f"/api/v1/incidents/{iid}/handover")).text
