"""SLA targets on incidents/cases and the asset inventory.

Alerts, hosts and assets are SYNTHETIC TEST FIXTURES.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.db.session import get_sessionmaker
from vexora.soc_operations import sla
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.assets import service as assets
from vexora.soc_operations.assets.models import Asset
from vexora.soc_operations.incidents.models import Incident
from vexora.soc_operations.triage import prescore


def test_sla_states() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    due = t0 + timedelta(minutes=100)
    ev = sla.evaluate
    assert ev(t0, None, None, t0, 25) is None  # not tracked
    assert ev(t0, due, None, t0 + timedelta(minutes=10), 25)["state"] == "on_track"
    assert ev(t0, due, None, t0 + timedelta(minutes=80), 25)["state"] == "at_risk"
    late = ev(t0, due, None, t0 + timedelta(minutes=130), 25)
    assert late["state"] == "breached" and late["overdue_seconds"] == 1800
    assert ev(t0, due, t0 + timedelta(minutes=99), t0, 25)["state"] == "met"
    assert ev(t0, due, t0 + timedelta(minutes=101), t0, 25)["state"] == "late"


async def _clients(app):  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    return [AsyncClient(transport=t, base_url="http://testserver") for _ in range(4)]


async def test_sla_tracking_notification_and_filters(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=1)
    admin, l2, l1, aud = await _clients(app)
    async with admin, l2, l1, aud:
        await login(admin, await make_user("administrator"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(aud, await make_user("auditor"))

        # Off by default: incidents get no SLA.
        before = (
            await l2.post(
                "/api/v1/incidents",
                json={"title": "TEST no SLA", "category": "other", "alert_ids": [str(ids[0])]},
            )
        ).json()
        assert before["sla"] is None

        # Targets must not decrease (acknowledge <= contain <= close).
        bad = {"acknowledge_minutes": 60, "contain_minutes": 30, "close_minutes": 90}
        r = await admin.patch(
            "/api/v1/settings",
            json={"sla": {"incident": {"P1": bad, "P2": bad, "P3": bad, "P4": bad}}},
        )
        assert r.status_code == 422
        r = await admin.patch("/api/v1/settings", json={"sla": {"enabled": True}})
        assert r.status_code == 200, r.text
        assert r.json()["sla"]["enabled_since"]
        try:
            r = await l2.post(
                "/api/v1/incidents",
                json={
                    "title": "TEST SLA tracked",
                    "category": "other",
                    "priority": "P2",
                    "alert_ids": [str(ids[1])],
                },
            )
            inc = r.json()
            s = inc["sla"]
            assert set(s["targets"]) == {"acknowledge", "contain", "close"}
            assert s["state"] == "on_track" and s["next"]["target"] == "acknowledge"
            created = datetime.fromisoformat(inc["created_at"])
            ack_due = datetime.fromisoformat(s["targets"]["acknowledge"]["due_at"])
            assert ack_due - created == timedelta(minutes=60)  # P2 default
            # The incident opened before SLA was enabled is still not tracked.
            assert (await l2.get(f"/api/v1/incidents/{before['id']}")).json()["sla"] is None

            # Priority change re-stamps the targets.
            p1 = (await l2.patch(f"/api/v1/incidents/{inc['id']}", json={"priority": "P1"})).json()
            due = datetime.fromisoformat(p1["sla"]["targets"]["acknowledge"]["due_at"])
            assert due - created == timedelta(minutes=15)

            # Move the clock: the acknowledge target is now breached.
            async with get_sessionmaker()() as db:
                row = await db.get(Incident, uuid.UUID(inc["id"]))
                assert row is not None
                row.created_at = row.created_at - timedelta(hours=1)
                row.sla_ack_due_at = row.created_at + timedelta(minutes=15)
                await db.commit()
            got = (await l2.get(f"/api/v1/incidents/{inc['id']}")).json()["sla"]
            assert got["targets"]["acknowledge"]["state"] == "breached"
            assert got["state"] == "breached"
            listed = (await l2.get("/api/v1/incidents", params={"sla": "breached"})).json()
            assert inc["id"] in [i["id"] for i in listed["items"]]
            assert before["id"] not in [i["id"] for i in listed["items"]]
            stats = (await l2.get("/api/v1/incidents/stats")).json()["sla"]
            assert stats["enabled"] and stats["open_breached"] >= 1

            # The worker notifies once per target and state.
            async with get_sessionmaker()() as db:
                first = await sla.tick(db)
            async with get_sessionmaker()() as db:
                again = await sla.tick(db)
                row = await db.get(Incident, uuid.UUID(inc["id"]))
                assert row is not None and "acknowledge:breached" in row.sla_notified
            assert first["notified"] >= 1
            assert again["notified"] == 0

            # Acknowledging late records "late", not "met".
            ack = (
                await l2.post(
                    f"/api/v1/incidents/{inc['id']}/status", json={"status": "acknowledged"}
                )
            ).json()
            assert ack["sla"]["targets"]["acknowledge"]["state"] == "late"

            # Cases get a verdict target from the worker pass.
            case = (
                await l2.post(
                    "/api/v1/investigations",
                    json={"title": "TEST SLA case", "alert_ids": [str(ids[0])]},
                )
            ).json()
            async with get_sessionmaker()() as db:
                await sla.tick(db)
            got_case = (await l2.get(f"/api/v1/investigations/{case['id']}")).json()
            assert got_case["sla"]["targets"]["verdict"]["state"] == "on_track"
        finally:
            await admin.patch("/api/v1/settings", json={"sla": {"enabled": False}})


async def test_asset_inventory_permissions_import_and_scoring(app) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    host = f"test-db-{tag}.corp.test"
    eng, l1, viewer, l2 = await _clients(app)
    async with eng, l1, viewer, l2:
        await login(eng, await make_user("security_engineer"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(viewer, await make_user("viewer"))
        await login(l2, await make_user("soc_analyst_l2"))

        body = {"hostname": host.upper(), "ips": ["10.20.30.40"], "criticality": "critical"}
        assert (await l1.post("/api/v1/assets", json=body)).status_code == 403
        r = await eng.post("/api/v1/assets", json=body)
        assert r.status_code == 201, r.text
        a = r.json()
        assert a["hostname"] == host and a["sources"].get("manual")
        assert (await eng.post("/api/v1/assets", json=body)).status_code == 409
        bad = await eng.post("/api/v1/assets", json={"hostname": "10.1.1.1"})
        assert bad.status_code == 422  # an IP is not a host name
        assert (await viewer.get("/api/v1/assets")).status_code == 403
        listed = (await l1.get("/api/v1/assets", params={"q": tag})).json()
        assert [x["id"] for x in listed["items"]] == [a["id"]]

        # Edit and explicit clear.
        r = await eng.patch(
            f"/api/v1/assets/{a['id']}",
            json={"owner": "DBA team", "tags": ["Tier0", "tier0", "db"]},
        )
        assert r.json()["owner"] == "DBA team" and r.json()["tags"] == ["tier0", "db"]
        r = await eng.patch(f"/api/v1/assets/{a['id']}", json={"clear": ["owner"]})
        assert r.json()["owner"] is None

        # CSV import: valid rows applied, bad rows reported, existing rows updated.
        csv_text = (
            "hostname,ips,criticality,environment,owner,tags\n"
            f"test-web-{tag},10.20.30.41,high,production,Web team,web;dmz\n"
            f"{host},,critical,production,DBA team,\n"
            "not a host!,,,,,\n"
            f"test-bad-{tag},,urgent,,,\n"
        )
        files = {"file": ("assets.csv", csv_text.encode(), "text/csv")}
        dry = (await eng.post("/api/v1/assets/import?dry_run=true", files=files)).json()
        assert dry["valid"] == 2 and dry["created"] == 0 and len(dry["errors"]) == 2
        res = (await eng.post("/api/v1/assets/import", files=files)).json()
        assert res["created"] == 1 and res["updated"] == 1
        stats = (await l1.get("/api/v1/assets/stats")).json()
        assert stats["by_criticality"]["critical"] >= 1

    async with get_sessionmaker()() as db:
        # Matching: full name, first label, IP; criticality feeds the pre-score.
        found = await assets.match(db, [host, f"test-db-{tag}", "10.20.30.40", "unknown-host"])
        assert {k for k in found} == {host, f"test-db-{tag}", "10.20.30.40"}
        scores = await prescore.batch(
            db,
            [
                {"severity": "medium", "asset": f"test-db-{tag}"},
                {"severity": "medium", "asset": f"test-other-{tag}"},
            ],
        )
        assert scores[0][0] - scores[1][0] == 20
        assert any("critical asset" in w for w in scores[0][1])
        row = await db.scalar(select(Asset).where(Asset.hostname == host))
        assert row is not None and row.owner == "DBA team"

    # Discovery from alerts adds unseen hosts without touching manual fields.
    _, ids = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        seen_host = (await db.get(Alert, ids[0])).asset  # type: ignore[union-attr]
        n = await assets.discover_from_alerts(db, datetime.now(UTC) - timedelta(minutes=5))
        await db.commit()
        assert n >= 1
        found = await db.scalar(select(Asset).where(Asset.hostname == seen_host))
        assert found is not None and "alerts" in found.sources and found.criticality is None
        # A critical rating raises the default incident priority one level.
        found.criticality = "critical"
        await db.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("soc_analyst_l2"))
        inc = (
            await c.post(
                "/api/v1/incidents",
                json={
                    "title": "TEST critical asset",
                    "category": "other",
                    "alert_ids": [str(ids[0])],
                },
            )
        ).json()
        assert inc["severity"] == "medium" and inc["priority"] == "P2"  # P3 raised to P2
        detail = (await c.get(f"/api/v1/assets/{found.id}")).json()
        assert detail["recent_alerts"] and detail["incidents"][0]["id"] == inc["id"]
