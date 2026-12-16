"""Integration tests: audit immutability, settings, dashboard honesty, health."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.conftest import PASSWORD, login, make_user
from vexora.db.session import get_sessionmaker


@pytest.mark.parametrize(
    "stmt",
    ["UPDATE audit_logs SET action = 'tampered'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"],
)
async def test_audit_log_is_append_only(stmt: str) -> None:
    await make_user("viewer")  # guarantees at least one row exists
    async with get_sessionmaker()() as db:
        with pytest.raises(DBAPIError, match="append-only"):
            await db.execute(text(stmt))
        await db.rollback()


async def test_audit_query_and_filters(client: AsyncClient) -> None:
    await login(client, await make_user("auditor"))
    r = await client.get(
        "/api/v1/audit/logs", params={"category": "authentication", "page_size": 5}
    )
    assert r.status_code == 200
    items = r.json()["items"]
    assert items and all(i["category"] == "authentication" for i in items)
    # newest first
    stamps = [i["occurred_at"] for i in items]
    assert stamps == sorted(stamps, reverse=True)


async def test_settings_update_validation_and_audit(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    r = await client.patch("/api/v1/settings", json={"security": {"password_min_length": 8}})
    assert r.status_code == 422
    r = await client.patch("/api/v1/settings", json={"security": {"unknown": 1}})
    assert r.status_code == 422
    r = await client.patch("/api/v1/settings", json={"organization": {"name": "  Test Org  "}})
    assert r.status_code == 200 and r.json()["organization"]["name"] == "Test Org"
    logs = (await client.get("/api/v1/audit/logs", params={"action": "settings.update"})).json()
    change = logs["items"][0]["details"]["changes"]["organization"]["name"]
    assert change["after"] == "Test Org"


async def test_settings_manage_required(client: AsyncClient) -> None:
    await login(client, await make_user("security_engineer"))
    assert (await client.get("/api/v1/settings")).status_code == 200
    r = await client.patch("/api/v1/settings", json={"organization": {"name": "x"}})
    assert r.status_code == 403


async def test_mfa_required_policy_restricts_unenrolled_users(client: AsyncClient) -> None:
    admin_client = client
    await login(admin_client, await make_user("administrator"))
    assert (
        await admin_client.patch("/api/v1/settings", json={"security": {"mfa_required": True}})
    ).status_code == 200
    try:
        from httpx import ASGITransport

        app = admin_client._transport.app  # type: ignore[attr-defined]
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
            await login(c, await make_user("viewer"))
            me = (await c.get("/api/v1/auth/me")).json()
            assert "mfa_enrollment_required" in me["restrictions"]
            assert (await c.get("/api/v1/dashboard/summary")).status_code == 403
            assert (
                await c.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})
            ).status_code == 200
    finally:
        # The admin itself is now restricted; reset through the service layer.
        from vexora.api.context import Actor
        from vexora.core.rbac.registry import ALL_PERMISSION_CODES
        from vexora.core.settings import service as st

        async with get_sessionmaker()() as db:
            await st.update(
                db,
                Actor(None, "t", permissions=ALL_PERMISSION_CODES),
                st.SettingsPatch(security=st.SecurityPatch(mfa_required=False)),
            )


async def test_dashboard_reports_unavailable_not_zero(client: AsyncClient) -> None:
    await login(client, await make_user("viewer"))
    body = (await client.get("/api/v1/dashboard/summary")).json()
    assert body["data_status"] == "no_data_sources"
    assert all(c["available"] is False and c["reason"] for c in body["soc_capabilities"])
    # Viewer lacks users.read / audit.read → those sections are withheld, not faked.
    assert body["platform"] is None and body["recent_security_activity"] is None


async def test_dashboard_platform_metrics_for_admin(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    body = (await client.get("/api/v1/dashboard/summary")).json()
    assert body["platform"]["active_users"] >= 1
    assert isinstance(body["recent_security_activity"], list)


async def test_health(client: AsyncClient) -> None:
    assert (await client.get("/health/live")).json() == {"status": "ok"}
    r = await client.get("/health/ready")
    assert r.status_code == 200 and r.json()["checks"]["database"] == "ok"


async def test_security_headers_and_request_id(client: AsyncClient) -> None:
    r = await client.get("/health/live", headers={"X-Request-ID": "abcdef123456"})
    assert r.headers["x-request-id"] == "abcdef123456"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    r = await client.get("/health/live", headers={"X-Request-ID": "<script>"})
    assert r.headers["x-request-id"] != "<script>"


async def test_docs_disabled_by_default(client: AsyncClient) -> None:
    assert (await client.get("/api/docs")).status_code == 404
    assert (await client.get("/api/openapi.json")).status_code == 404


async def test_dashboard_soc_widgets_follow_permissions(client: AsyncClient) -> None:
    await login(client, await make_user("soc_manager"))
    body = (await client.get("/api/v1/dashboard/summary")).json()
    soc = body["soc"]
    assert {"incidents", "investigations", "ai", "response", "threat_intel"} <= set(soc)
    assert all(c["kind_label"] for c in soc["integrations"]["connectors"])
    assert soc["incidents"]["open"] >= 0 and "open_by_priority" in soc["incidents"]
    assert all(c["available_in_phase"] is None for c in body["soc_capabilities"])  # no phases
    if not soc["threat_intel"]["available"]:
        assert soc["threat_intel"]["reason"]


async def test_dashboard_withholds_widgets_without_permission(client: AsyncClient) -> None:
    await login(client, await make_user("viewer"))
    soc = (await client.get("/api/v1/dashboard/summary")).json()["soc"]
    assert "incidents" not in soc and "response" not in soc and "integrations" not in soc


async def test_dashboard_trend_funnel_assets_and_response_times() -> None:
    from vexora.reporting.dashboard import soc

    async with get_sessionmaker()() as db:
        day = soc.last(24, "24 hours")
        t = await soc.alert_trend(db, day)
        assert t["bucket"] == "hour" and 24 <= len(t["series"]) <= 25
        assert t["total"] == sum(x["total"] for x in t["series"]) and t["previous"] >= 0
        month = soc.last(720, "30 days")
        tm = await soc.alert_trend(db, month)
        assert tm["bucket"] == "day" and 30 <= len(tm["series"]) <= 31
        assert tm["previous"] is not None  # 60 days back is still inside retention
        assert (await soc.alert_trend(db, soc.last(2160, "90 days")))["previous"] is None
        f = await soc.triage_funnel(db, month)
        assert f["received"] >= f["handled"] >= 0 and f["received"] >= f["ai_analysed"]
        a = await soc.top_assets(db, month)
        assert len(a["assets"]) <= 8 and all(x["alerts"] >= x["high"] for x in a["assets"])
        r = await soc.response_times(db, month)
        assert len(r["oldest_open"]) <= 5
        assert r["median_acknowledge_s"] is None or r["median_acknowledge_s"] >= 0


async def test_dashboard_time_ranges(client: AsyncClient) -> None:
    from datetime import UTC, datetime, timedelta

    await login(client, await make_user("soc_manager"))
    url = "/api/v1/dashboard/summary"
    default = (await client.get(url)).json()
    assert default["range"]["label"] == "7 days" and default["range"]["bucket"] == "day"
    day = (await client.get(url, params={"range": "24h"})).json()
    assert day["range"]["bucket"] == "hour"
    assert day["alerts"] is None or day["alerts"]["hours"] == 24
    assert "by_status" in day["soc"].get("alert_workflow", {"by_status": {}})
    now = datetime.now(UTC)
    ok = await client.get(
        url, params={"start": (now - timedelta(days=20)).isoformat(), "end": now.isoformat()}
    )
    assert ok.status_code == 200 and ok.json()["range"]["bucket"] == "day"
    too_long = await client.get(
        url, params={"start": (now - timedelta(days=95)).isoformat(), "end": now.isoformat()}
    )
    assert too_long.status_code == 422
    problems = too_long.json()["error"]["details"]["problems"]
    assert any("at most 90 days" in x for x in problems) and any(
        "kept 90 days" in x for x in problems
    )
    backwards = await client.get(
        url, params={"start": now.isoformat(), "end": (now - timedelta(days=1)).isoformat()}
    )
    assert backwards.status_code == 422
    half = await client.get(url, params={"start": now.isoformat()})
    assert half.status_code == 422
    assert (await client.get(url, params={"range": "365d"})).status_code == 422


async def test_dashboard_layout_is_saved_per_user_and_reset(client: AsyncClient) -> None:
    await login(client, await make_user("viewer"))
    assert (await client.get("/api/v1/dashboard/layout")).json() == {"widgets": None}
    body = {
        "widgets": [
            {"id": "posture", "size": "l"},
            {"id": "ai", "size": "s"},
            {"id": "posture", "size": "s"},
        ]
    }
    r = await client.put("/api/v1/dashboard/layout", json=body)
    assert r.status_code == 200
    assert r.json()["widgets"] == [{"id": "posture", "size": "l"}, {"id": "ai", "size": "s"}]
    assert (await client.get("/api/v1/dashboard/layout")).json()["widgets"][1]["id"] == "ai"
    bad = await client.put(
        "/api/v1/dashboard/layout", json={"widgets": [{"id": "<script>", "size": "xl"}]}
    )
    assert bad.status_code == 422
    assert (await client.delete("/api/v1/dashboard/layout")).status_code == 204
    assert (await client.get("/api/v1/dashboard/layout")).json() == {"widgets": None}


def test_empty_version_env_falls_back_to_version_file(monkeypatch: pytest.MonkeyPatch) -> None:
    import vexora
    from vexora.config import Settings

    monkeypatch.setenv("VEXORA_VERSION", "")
    assert Settings().version == vexora.__version__ and Settings().version
    monkeypatch.setenv("VEXORA_VERSION", "1.2.3")
    assert Settings().version == "1.2.3"
