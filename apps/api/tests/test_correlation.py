"""entity registry, attack graph and timeline.

Alerts are SYNTHETIC TEST FIXTURES (tests/test_ai.make_run_with_alerts and the
in-process Wazuh mock).
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import timedelta

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from tests.test_integrations import (  # noqa: F401  (autouse probe stub for *.invalid hosts)
    DOCS,
    FakeIndexer,
    _stub_probe_for_fixture_hosts,
    adapter_for,
    make_connector,
)
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import service
from vexora.soc_operations.correlation.models import AlertEntity, Entity


async def _entity(db, typ: str, value: str) -> Entity | None:  # type: ignore[no-untyped-def]
    return await db.scalar(select(Entity).where(Entity.type == typ, Entity.key == value.lower()))


async def test_link_is_idempotent_and_case_insensitive() -> None:
    _, ids = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        primary = await db.get(Alert, ids[0])
        host = primary.asset
        # A second spelling of the same host must resolve to the same entity.
        primary.entities = [*primary.entities, {"type": "host", "value": host.upper()}]
        await db.commit()
        assert await service.link_alerts(db, ids) > 0
        again = await service.link_alerts(db, ids)
        await db.commit()
        assert again == 0
        e = await _entity(db, "host", host)
        assert e is not None and e.alert_count == 2
        n = await db.scalar(
            select(func.count()).select_from(Entity).where(Entity.key == host.lower())
        )
        assert n == 1


async def test_sync_registers_entities_automatically() -> None:
    c = await make_connector()
    async with get_sessionmaker()() as db:
        await integrations.sync(
            db, await db.get(Connector, c.id), adapter=adapter_for(FakeIndexer(DOCS))
        )
        e = await _entity(db, "host", "test-host-01")
        assert e is not None and e.alert_count >= 3
        linked = await db.scalar(
            select(func.count())
            .select_from(AlertEntity)
            .join(Alert, Alert.id == AlertEntity.alert_id)
            .where(Alert.connector_id == c.id)
        )
        assert linked >= 9  # host, agent IP, source IP, users … per alert


async def test_graph_timeline_entities_and_exports(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=2)
    async with get_sessionmaker()() as db:
        oldest = await db.get(Alert, ids[2])
        oldest.mitre_tactics = ["Initial Access"]  # earlier tactic on the oldest alert
        await db.commit()
        await service.link_alerts(db, ids)
        await db.commit()
        host = (await db.get(Alert, ids[0])).asset
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as viewer,
    ):
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(viewer, await make_user("viewer"))
        assert (
            await viewer.get("/api/v1/correlation/graph", params={"alert_id": str(ids[0])})
        ).status_code == 403
        assert (
            await l1.get(
                "/api/v1/correlation/graph",
                params={"alert_id": str(ids[0]), "entity_id": str(uuid.uuid4())},
            )
        ).status_code == 422

        g = (await l1.get("/api/v1/correlation/graph", params={"alert_id": str(ids[0])})).json()
        alert_nodes = {n["ref"]: n for n in g["nodes"] if n["kind"] == "alert"}
        assert set(alert_nodes) == {str(i) for i in ids} and alert_nodes[str(ids[0])]["seed"]
        kinds = {e["kind"] for e in g["edges"]}
        assert kinds == {"observed", "correlated", "temporal"}
        assert all(e["evidence"] for e in g["edges"])
        temporal = [e for e in g["edges"] if e["kind"] == "temporal"]
        assert all(e["gap_seconds"] >= 0 for e in temporal)
        seq = g["tactic_sequence"]
        assert [s["tactic"] for s in seq["steps"]] == ["initial access", "credential access"]
        assert seq["follows_kill_chain_order"] is True and "not proof" in seq["note"]

        hits = (
            await l1.get("/api/v1/correlation/entities", params={"q": host, "type": "host"})
        ).json()
        [ent] = [h for h in hits if h["value"].lower() == host.lower()]
        prof = (await l1.get(f"/api/v1/correlation/entities/{ent['id']}")).json()
        assert prof["alert_count"] == 3 and {c["type"] for c in prof["co_occurring"]} >= {
            "user",
            "ip",
        }
        g2 = (
            await l1.get("/api/v1/correlation/graph", params={"entity_id": ent["id"], "hours": 48})
        ).json()
        assert any(n["seed"] for n in g2["nodes"] if n["kind"] == "host")

        # Investigation timeline includes analyst actions; times keep source fidelity.
        iid = (
            await l2.post(
                "/api/v1/investigations",
                json={"title": "TEST timeline", "alert_ids": [str(ids[0])]},
            )
        ).json()["id"]
        await l2.post(f"/api/v1/investigations/{iid}/notes", json={"body": "TEST note"})
        tl = (await l1.get("/api/v1/correlation/timeline", params={"investigation_id": iid})).json()
        assert [i["kind"] for i in tl["items"]].count("alert") == 1
        assert any(i["kind"] == "analyst" and i["action"] == "note" for i in tl["items"])
        times = [i["time"] for i in tl["items"]]
        assert times == sorted(times)
        ctx = (
            await l1.get(
                "/api/v1/correlation/timeline", params={"alert_id": str(ids[0]), "hours": 2}
            )
        ).json()
        assert {i["id"] for i in ctx["items"]} == {str(i) for i in ids}

        assert (
            await l1.get("/api/v1/correlation/export", params={"investigation_id": iid})
        ).status_code == 403
        r = await l2.get(
            "/api/v1/correlation/export", params={"investigation_id": iid, "format": "csv"}
        )
        assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
        rows = list(csv.reader(io.StringIO(r.text)))
        assert rows[0][:4] == ["time_utc", "source_time", "source_timezone", "kind"]
        assert {row[3] for row in rows[1:]} == {"alert", "analyst"}
        gj = await l2.get(
            "/api/v1/correlation/export", params={"what": "graph", "alert_id": str(ids[0])}
        )
        assert gj.json()["counts"]["alerts"] == 3
        logs = (await l2.get("/api/v1/investigations")).status_code
        assert logs == 200


async def test_window_bounds_related_alerts() -> None:
    from vexora.soc_operations.correlation import graph

    _, ids = await make_run_with_alerts(n_related=1)
    async with get_sessionmaker()() as db:
        far = await db.get(Alert, ids[1])
        far.event_time = far.event_time - timedelta(days=5)
        await db.commit()
        await service.link_alerts(db, ids)
        await db.commit()
        seed = await graph.resolve_seed(
            db, investigation_id=None, alert_id=ids[0], entity_id=None, hours=24
        )
        g = await graph.build_graph(db, seed)
        assert {n["ref"] for n in g["nodes"] if n["kind"] == "alert"} == {str(ids[0])}
