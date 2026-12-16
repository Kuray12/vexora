"""Hardening of SOC objects: cross-object read gates (H24, H45), LIKE escaping (H25), incident
audit redaction (H40), task assignees (H42), evidence on closed incidents (H43) and bulk
"investigating" case membership (H44)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.assets import service as assets
from vexora.soc_operations.assets.models import Asset
from vexora.soc_operations.assets.router import _alert_match
from vexora.soc_operations.incidents.models import Incident
from vexora.soc_operations.investigations.models import Investigation, InvestigationAlert


async def _custom(admin: AsyncClient, c: AsyncClient, perms: list[str]) -> None:
    role = (
        await admin.post(
            "/api/v1/roles",
            json={"name": f"Hard {uuid.uuid4().hex[:8]}", "permissions": perms},
        )
    ).json()
    member = await make_user("viewer")
    r = await admin.put(f"/api/v1/users/{member.id}/roles", json={"role_ids": [role["id"]]})
    assert r.status_code == 200, r.text
    await login(c, member)


def _clients(app: Any, n: int) -> list[AsyncClient]:
    t = ASGITransport(app=app)
    return [AsyncClient(transport=t, base_url="http://testserver") for _ in range(n)]


# ------------------------------------------------------------------ H24 / H45 read gates


async def test_asset_detail_hides_alerts_without_alerts_read(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        host = (await db.get(Alert, ids[0])).asset  # type: ignore[union-attr]
        await assets.discover_from_alerts(db, datetime.now(UTC) - timedelta(minutes=5))
        await db.commit()
        aid = await db.scalar(select(Asset.id).where(Asset.hostname == host))
    admin, l2, only = _clients(app, 3)
    async with admin, l2, only:
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        await _custom(admin, only, ["assets.read"])
        full = (await l2.get(f"/api/v1/assets/{aid}")).json()
        assert full["recent_alerts"] and full["alerts_by_severity_30d"]
        r = await only.get(f"/api/v1/assets/{aid}")
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["recent_alerts"] == [] and d["alerts_by_severity_30d"] == {}
        assert "TEST FIXTURE sshd" not in r.text
        assert d["alerts_30d"] == full["alerts_30d"]  # the count stays (as in the list)


async def test_incident_and_case_detail_gate_alerts_and_asset_inventory(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=1)
    owner = f"OWNER-{uuid.uuid4().hex[:8]}"
    async with get_sessionmaker()() as db:
        host = (await db.get(Alert, ids[0])).asset  # type: ignore[union-attr]
        await assets.discover_from_alerts(db, datetime.now(UTC) - timedelta(minutes=5))
        row = await db.scalar(select(Asset).where(Asset.hostname == host))
        assert row is not None
        row.owner, row.criticality = owner, "high"
        await db.commit()
    admin, l2, inc_only, inv_only = _clients(app, 4)
    async with admin, l2, inc_only, inv_only:
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        await _custom(admin, inc_only, ["incidents.read"])
        await _custom(admin, inv_only, ["investigation.read"])
        iid = (
            await l2.post(
                "/api/v1/incidents", json={"title": "TEST H45", "alert_ids": [str(ids[0])]}
            )
        ).json()["id"]
        inv = (
            await l2.post(
                "/api/v1/investigations", json={"title": "TEST H45", "alert_ids": [str(ids[0])]}
            )
        ).json()["id"]

        d = (await l2.get(f"/api/v1/incidents/{iid}")).json()
        assert d["alerts"] and d["alerts_restricted"] is False
        r = await inc_only.get(f"/api/v1/incidents/{iid}")
        assert r.status_code == 200, r.text
        assert r.json()["alerts"] == [] and r.json()["alerts_restricted"] is True
        assert "TEST FIXTURE sshd" not in r.text

        d = (await l2.get(f"/api/v1/investigations/{inv}")).json()
        assert d["alerts"] and any(a["owner"] == owner for a in d["assets"])
        r = await inv_only.get(f"/api/v1/investigations/{inv}")
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["alerts"] == [] and d["alerts_restricted"] and d["assets_restricted"]
        assert owner not in r.text and all(a["criticality"] is None for a in d["assets"])


# ------------------------------------------------------------------ H25 LIKE escaping


async def test_alert_match_escapes_like_wildcards() -> None:
    tag = uuid.uuid4().hex[:6]
    now = datetime.now(UTC)

    def alert(asset: str) -> Alert:
        return Alert(
            id=uuid.uuid4(),
            connector_id=None,
            source_vendor="wazuh",
            source_product="wazuh-indexer",
            source_event_id=f"TEST-H25-{uuid.uuid4().hex}",
            source_ref=f"test/{tag}",
            event_time=now,
            severity="low",
            source_severity="level 3",
            source_level=3,
            title="TEST H25",
            rule_id="1",
            rule_groups=[],
            category="other",
            signals=[],
            mitre_techniques=[],
            mitre_tactics=[],
            entities=[],
            asset=asset,
            status="new",
            raw={},
            raw_truncated=False,
        )

    own, other = alert(f"web_{tag}.corp"), alert(f"webx{tag}.corp")
    pct = alert(f"db{tag}x.corp")
    async with get_sessionmaker()() as db:
        db.add_all([own, other, pct])
        await db.commit()
        try:
            web = Asset(hostname=f"web_{tag}", short_name=f"web_{tag}", ips=[])
            got = set((await db.scalars(select(Alert.id).where(_alert_match(web)))).all())
            assert own.id in got and other.id not in got
            per = Asset(hostname=f"db{tag}%", short_name=f"db{tag}%", ips=[])
            assert pct.id not in set(
                (await db.scalars(select(Alert.id).where(_alert_match(per)))).all()
            )
        finally:
            await db.execute(delete(Alert).where(Alert.id.in_([own.id, other.id, pct.id])))
            await db.commit()


# ------------------------------------------------------------------ H40 audit redaction


async def test_incident_audit_records_no_free_text(app) -> None:  # type: ignore[no-untyped-def]
    title = f"TITLE-{uuid.uuid4().hex[:8]}"
    summary = f"SUMMARY-{uuid.uuid4().hex[:8]}"
    reason = f"REASON-{uuid.uuid4().hex[:8]}"
    admin, l2 = _clients(app, 2)
    async with admin, l2:
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        iid = (await l2.post("/api/v1/incidents", json={"title": title})).json()["id"]
        r = await l2.patch(f"/api/v1/incidents/{iid}", json={"summary": summary})
        assert r.status_code == 200, r.text
        r = await l2.post(f"/api/v1/incidents/{iid}/escalate", json={"level": 1, "reason": reason})
        assert r.status_code == 200, r.text
        logs = await admin.get(
            "/api/v1/audit/logs", params={"category": "incidents", "page_size": 100}
        )
        assert logs.status_code == 200, logs.text
        assert "incident.update" in logs.text and "incident.escalate" in logs.text
        for secret in (title, summary, reason):
            assert secret not in logs.text
        # the history itself is kept on the incident (incidents.read)
        d = (await l2.get(f"/api/v1/incidents/{iid}")).json()
        edited = [e for e in d["entries"] if e["kind"] == "edited"]
        assert edited and edited[0]["data"]["summary"]["after"] == summary
        assert any(e["body"] == reason for e in d["entries"])


# ------------------------------------------------------------------ H42 / H43 incident writes


async def test_task_assignee_needs_assign_and_an_active_user(app) -> None:  # type: ignore[no-untyped-def]
    ir, l2 = _clients(app, 2)
    async with ir, l2:
        await login(ir, await make_user("incident_responder"))  # incidents.update, no .assign
        me = await make_user("soc_analyst_l2")
        await login(l2, me)
        iid = (await l2.post("/api/v1/incidents", json={"title": "TEST H42"})).json()["id"]
        url = f"/api/v1/incidents/{iid}/tasks"
        r = await ir.post(url, json={"title": "Isolate host", "assignee_id": str(me.id)})
        assert r.status_code == 403, r.text
        assert (await ir.post(url, json={"title": "Isolate host"})).status_code == 201
        r = await l2.post(url, json={"title": "Reset creds", "assignee_id": str(uuid.uuid4())})
        assert r.status_code == 404, r.text
        r = await l2.post(url, json={"title": "Reset creds", "assignee_id": str(me.id)})
        assert r.status_code == 201, r.text


async def test_evidence_refused_on_closed_incident(app) -> None:  # type: ignore[no-untyped-def]
    (ir,) = _clients(app, 1)
    async with ir:
        await login(ir, await make_user("incident_responder"))
        iid = (await ir.post("/api/v1/incidents", json={"title": "TEST H43"})).json()["id"]
        async with get_sessionmaker()() as db:
            inc = await db.get(Incident, uuid.UUID(iid))
            assert inc is not None
            inc.status, inc.resolution = "closed", "resolved"
            await db.commit()
        r = await ir.post(
            f"/api/v1/incidents/{iid}/evidence", files={"file": ("x.txt", b"x", "text/plain")}
        )
        assert r.status_code == 409 and "closed" in r.text, r.text


# ------------------------------------------------------------------ H44 bulk investigating


async def test_bulk_investigating_does_not_merge_unrelated_alerts(app) -> None:  # type: ignore[no-untyped-def]
    from vexora.soc_operations.investigations import auto_case

    _, a_ids = await make_run_with_alerts(n_related=0)
    _, b_ids = await make_run_with_alerts(n_related=0)  # another host
    a, b = a_ids[0], b_ids[0]
    async with get_sessionmaker()() as db:
        case_id = await auto_case.ensure_case(db, [a], origin="ai", reason="TEST H44")
        assert case_id
        case = await db.get(Investigation, case_id)
        assert case is not None
        case.status, case.verdict, case.verdict_source = "concluded", "benign", "ai"
        await db.commit()
    (l2,) = _clients(app, 1)
    async with l2:
        await login(l2, await make_user("soc_analyst_l2"))
        r = await l2.post(
            "/api/v1/alerts/status", json={"ids": [str(a), str(b)], "status": "investigating"}
        )
        assert r.status_code == 200, r.text
    async with get_sessionmaker()() as db:
        members = set(
            (
                await db.scalars(
                    select(InvestigationAlert.alert_id).where(
                        InvestigationAlert.investigation_id == case_id
                    )
                )
            ).all()
        )
        assert members == {a}  # b was not pulled into a's case
        case = await db.get(Investigation, case_id)
        assert case is not None and case.status == "concluded" and case.verdict == "benign"
        b_case = await db.scalar(
            select(InvestigationAlert.investigation_id).where(InvestigationAlert.alert_id == b)
        )
        assert b_case is not None and b_case != case_id  # b got its own case
