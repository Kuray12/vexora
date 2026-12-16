"""Hardening of hunting: no backslash in AQL (H50), no dot index segments (H51), saved-hunt
references validated (H52)."""

from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors.base import ConnectorError
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.hunting import guard, service
from vexora.threat_intelligence.hunting.models import SavedHunt


@pytest.mark.parametrize(
    "q",
    [
        # if Ariel does not treat \' as an escape, LAST would be live code here
        "SELECT * FROM events WHERE username = 'a\\' LAST 9999 DAYS --'",
        "SELECT * FROM events WHERE filename = 'C:\\Windows\\x.exe'",
        "SELECT * FROM events WHERE a = \\'x'",
    ],
)
def test_aql_rejects_backslashes(q: str) -> None:
    with pytest.raises(ConnectorError, match="backslash"):
        guard.aql(q, limit=10, minutes=60)


def test_aql_still_accepts_plain_queries() -> None:
    q = "SELECT sourceip FROM events WHERE filename LIKE '%Windows%x.exe' AND username = 'it''s'"
    assert guard.aql(q, limit=11, minutes=5).endswith("LIMIT 11 LAST 5 MINUTES")


@pytest.mark.parametrize(
    ("idx", "ok"),
    [
        ("wazuh-alerts-*", True),
        ("logs-*,alerts-*", True),
        ("*", True),
        ("remote:logs-*", True),
        ("main", True),
        (".", False),
        ("..", False),
        (".kibana", False),
        ("logs-*,..", False),
        ("remote:..", False),
        ("a,,b", False),
        ("", False),
        ("../x", False),
    ],
)
def test_index_patterns(idx: str, ok: bool) -> None:
    assert service.valid_index(idx) is ok


def _conn(kind: str, vendor: str, product: str) -> Connector:
    return Connector(
        id=uuid.uuid4(),
        name=f"TEST H52 {uuid.uuid4().hex[:6]}",
        kind=kind,
        vendor=vendor,
        product=product,
        enabled=False,
        config={"url": "https://x.test.invalid"},
        sync_interval_seconds=3600,
    )


async def test_saved_hunt_references_are_validated(app) -> None:  # type: ignore[no-untyped-def]
    siem, other_siem = _conn("siem", "wazuh", "wazuh-indexer"), _conn("siem", "splunk", "splunk")
    fw = _conn("network", "fortinet", "fortigate")
    async with get_sessionmaker()() as db:
        db.add_all([siem, other_siem, fw])
        await db.commit()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
            await login(c, await make_user("threat_hunter"))
            body = {"name": "TEST H52", "connector_id": str(fw.id), "query": "x"}
            assert (await c.post("/api/v1/hunting/saved", json=body)).status_code == 404
            s = await c.post("/api/v1/hunting/saved", json={**body, "connector_id": str(siem.id)})
            assert s.status_code == 201, s.text
            sid = s.json()["id"]
            run = {"connector_id": str(siem.id), "query": "x", "saved_hunt_id": str(uuid.uuid4())}
            r = await c.post("/api/v1/hunting/run", json=run)
            assert r.status_code == 404 and "Saved hunt" in r.text, r.text
            r = await c.post(
                "/api/v1/hunting/run",
                json={**run, "connector_id": str(other_siem.id), "saved_hunt_id": sid},
            )
            assert r.status_code == 422 and "another connector" in r.text, r.text
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(SavedHunt).where(SavedHunt.connector_id == siem.id))
            await db.execute(
                delete(Connector).where(Connector.id.in_([siem.id, other_siem.id, fw.id]))
            )
            await db.commit()
