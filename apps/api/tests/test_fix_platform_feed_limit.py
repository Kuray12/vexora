"""F04 follow-up: anonymous failed pulls cannot rate-limit the firewall's valid feed pulls."""

from __future__ import annotations

import secrets

from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from tests.test_blocklist_feed import _basic, feed_fw  # noqa: F401  (fixture)
from vexora.automation.response.feed import router as feed_router


async def test_failed_pulls_do_not_lock_out_valid_pulls(app, feed_fw, monkeypatch) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    monkeypatch.setattr(feed_router, "PULLS_PER_MINUTE", 3)
    # a client address no earlier test used, so the shared limiter has no hits for it yet
    ip = f"198.18.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    monkeypatch.setattr(feed_router, "client_ip", lambda _request: ip)
    admin = await make_user("administrator")
    url = f"/api/v1/feeds/{feed_fw.id}/blocklist.txt"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as http:
        await login(http, admin)
        tok = (await http.post(f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token")).json()

    # Same source address (one shared proxy IP) for the attacker and the firewall.
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as fw:
        codes = [(await fw.get(url, headers=_basic("wrong-token"))).status_code for _ in range(5)]
        assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
        r = await fw.get(url, headers=_basic(tok["token"]))
        assert r.status_code == 200, r.text


async def test_valid_pulls_are_still_limited_per_feed(app, feed_fw, monkeypatch) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    monkeypatch.setattr(feed_router, "PULLS_PER_MINUTE", 2)
    admin = await make_user("administrator")
    url = f"/api/v1/feeds/{feed_fw.id}/blocklist.txt"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as http:
        await login(http, admin)
        tok = (await http.post(f"/api/v1/integrations/connectors/{feed_fw.id}/feed-token")).json()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://t") as fw:
        codes = [(await fw.get(url, headers=_basic(tok["token"]))).status_code for _ in range(3)]
        assert codes == [200, 200, 429]
