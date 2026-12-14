"""Paged TI sync: a page limit must never advance the cursor past unread data."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from tests.conftest import login, make_user
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors.models import Connector
from vexora.threat_intelligence.threat_intel import service as ti
from vexora.threat_intelligence.threat_intel.adapters import IndicatorIn
from vexora.threat_intelligence.threat_intel.models import Indicator


class PagedSource:
    """5 pages of 2 indicators; records the (since, token) of every call."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.calls: list[tuple[datetime, Any]] = []

    async def fetch(self, since: datetime, token: Any) -> tuple[list[IndicatorIn], Any]:
        self.calls.append((since, token))
        page = token or 0
        items = [
            IndicatorIn("domain", f"p{page}-{i}.{self.tag}.test", f"p{page}-{i}.{self.tag}.test")
            for i in range(2)
        ]
        return items, (page + 1 if page < 4 else None)

    async def aclose(self) -> None:
        pass


async def test_page_limit_resumes_instead_of_skipping(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(ti, "MAX_PAGES", 2)
    tag = uuid.uuid4().hex[:8]
    t = ASGITransport(app=app)
    async with AsyncClient(transport=t, base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        r = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": f"TEST paged {tag}",
                "vendor": "abusech",
                "product": "urlhaus",
                "config": {},
                "credentials": {"auth_key": "x" * 20},
                "sync_interval_seconds": 3600,
            },
        )
        assert r.status_code == 201, r.text
        cid = uuid.UUID(r.json()["id"])
    src = PagedSource(tag)
    async with get_sessionmaker()() as db:

        async def count() -> int:
            return int(
                await db.scalar(
                    select(func.count()).select_from(Indicator).where(Indicator.connector_id == cid)
                )
                or 0
            )

        j1 = await integrations.sync(db, await db.get(Connector, cid), adapter=src)
        assert j1.status == "succeeded" and await count() == 4
        c = await db.get(Connector, cid)
        assert c.cursor["resume"]["token"] == 2 and "since" not in c.cursor
        first_since = src.calls[0][0]
        assert (c.next_sync_at - c.last_sync_at).total_seconds() < 120  # backlog: soon

        j2 = await integrations.sync(db, await db.get(Connector, cid), adapter=src)
        assert j2.status == "succeeded" and await count() == 8
        assert src.calls[2] == (first_since, 2)  # same filter, next page
        j3 = await integrations.sync(db, await db.get(Connector, cid), adapter=src)
        assert await count() == 10 and j3.status == "succeeded"
        c = await db.get(Connector, cid)
        await db.refresh(c)
        assert "resume" not in c.cursor
        # Done: next window starts where the backlog started (catches updates made meanwhile).
        assert datetime.fromisoformat(c.cursor["since"]) <= j1.finished_at
        assert (c.next_sync_at - c.last_sync_at).total_seconds() > 3000
