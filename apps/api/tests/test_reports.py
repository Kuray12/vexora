"""Report generation tests (PDF content, RBAC, integrity, data accuracy)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient

from tests.conftest import login, make_user
from vexora.api.errors import ValidationFailed
from vexora.db.session import get_sessionmaker
from vexora.reporting.reports import collect, service
from vexora.reporting.reports.render import _nice_step


def test_period_resolution_is_timezone_aware() -> None:
    today = datetime.now(UTC).date() - timedelta(days=1)
    p = service.resolve_period(today, today, "Asia/Jakarta")
    # 00:00 WIB == 17:00 UTC the previous day; the period is exactly 24h.
    assert p.start.hour == 17 and (p.end - p.start) == timedelta(days=1)
    assert p.bucket == "day" and len(p.bucket_labels()) == 1


@pytest.mark.parametrize(
    ("start", "end", "tz", "code"),
    [
        (date(2026, 1, 10), date(2026, 1, 1), "UTC", "invalid_period"),
        (date(2024, 1, 1), date(2025, 6, 1), "UTC", "period_too_long"),
        (date(2026, 1, 1), date(2026, 1, 2), "Mars/Base", "invalid_timezone"),
    ],
)
def test_period_validation(start: date, end: date, tz: str, code: str) -> None:
    with pytest.raises(ValidationFailed) as exc:
        service.resolve_period(start, end, tz)
    assert exc.value.code == code


def test_future_end_rejected() -> None:
    future = datetime.now(UTC).date() + timedelta(days=3)
    with pytest.raises(ValidationFailed):
        service.resolve_period(future - timedelta(days=10), future, "UTC")


def test_long_periods_bucket_by_week() -> None:
    end = datetime.now(UTC).date()
    p = service.resolve_period(end - timedelta(days=89), end, "UTC")
    assert p.bucket == "week"
    assert all(lbl.startswith("wk ") for _, lbl in p.bucket_labels())


@pytest.mark.parametrize(("raw", "step"), [(0.2, 1), (1.25, 2), (4.75, 5), (19, 20), (60, 100)])
def test_chart_ticks_are_round(raw: float, step: int) -> None:
    assert _nice_step(raw) == step


async def test_security_collector_counts_real_events(client: AsyncClient) -> None:
    today = datetime.now(UTC).date()
    p = service.resolve_period(today, today, "UTC")
    async with get_sessionmaker()() as db:
        before = await collect.security_access(db, p)
    await client.post(
        "/api/v1/auth/login",
        json={"identifier": "report-ghost@test.vexora.invalid", "password": "x"},
    )
    async with get_sessionmaker()() as db:
        after = await collect.security_access(db, p)
    assert after["failed"] == before["failed"] + 1
    assert (
        dict(after["reasons"]).get("unknown_user", 0)
        == dict(before["reasons"]).get("unknown_user", 0) + 1
    )


async def test_report_rbac_generation_download_and_integrity(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    today = datetime.now(UTC).date().isoformat()
    body = {
        "report_type": "audit_trail",
        "start_date": today,
        "end_date": today,
        "timezone": "Asia/Jakarta",
    }
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as aud,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as viewer,
    ):
        await login(aud, await make_user("auditor"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(viewer, await make_user("viewer"))

        assert (await viewer.get("/api/v1/reports")).status_code == 403
        assert (
            await l1.post("/api/v1/reports", json=body)
        ).status_code == 403  # no reports.generate
        # L2 may generate, but lacks audit.read for this report type.
        r = await l2.post("/api/v1/reports", json=body)
        assert r.status_code == 403 and r.json()["error"]["details"]["missing"] == ["audit.read"]

        types = {x["key"]: x for x in (await l2.get("/api/v1/reports/types")).json()}
        assert types["soc_operations"]["allowed"] and not types["audit_trail"]["allowed"]
        soc_sections = types["soc_operations"]["sections"]
        assert [s["title"] for s in soc_sections][6] == "Execution History"
        assert len(soc_sections) == 9 and types["audit_trail"]["sections"] is None
        assert {s["key"]: s["state"] for s in soc_sections}["execution_history"] == "included"

        bad = await aud.post("/api/v1/reports", json={**body, "categories": ["nope"]})
        assert bad.status_code == 422
        r = await aud.post("/api/v1/reports", json={**body, "categories": ["authentication"]})
        assert r.status_code == 201, r.text
        rep = r.json()
        assert rep["page_count"] >= 3 and rep["type_label"] == "Audit Trail Report"

        dl = await aud.get(f"/api/v1/reports/{rep['id']}/download")
        assert dl.status_code == 200
        assert dl.headers["content-type"] == "application/pdf"
        assert dl.content.startswith(b"%PDF-")
        assert (
            hashlib.sha256(dl.content).hexdigest()
            == rep["sha256"]
            == dl.headers["x-content-sha256"]
        )
        assert "attachment" in dl.headers["content-disposition"]

        # L2 cannot see or download an audit report (indistinguishable from missing).
        listing = (await l2.get("/api/v1/reports")).json()
        assert rep["id"] not in [x["id"] for x in listing["items"]]
        assert (await l2.get(f"/api/v1/reports/{rep['id']}/download")).status_code == 404

        # SOC operations report by L2 works. It is visible to L1 only if L1 holds a
        # permission of every section L2's report included.
        r = await l2.post("/api/v1/reports", json={**body, "report_type": "soc_operations"})
        assert r.status_code == 201, r.text
        soc_id = r.json()["id"]
        assert soc_id in [x["id"] for x in (await l2.get("/api/v1/reports")).json()["items"]]
        from vexora.reporting.reports import soc_sections as _sections

        l1_perms = frozenset((await l1.get("/api/v1/auth/me")).json()["permissions"])
        l1_ok = _sections.reader_may_read(r.json()["parameters"], l1_perms)
        l1_ids = [x["id"] for x in (await l1.get("/api/v1/reports")).json()["items"]]
        assert (soc_id in l1_ids) == l1_ok

        logs = (await aud.get("/api/v1/audit/logs", params={"category": "reporting"})).json()
        actions = {(i["action"], i["resource_id"]) for i in logs["items"]}
        assert ("report.generate", rep["id"]) in actions
        assert ("report.download", rep["id"]) in actions


async def test_security_access_report_renders_for_admin(client: AsyncClient) -> None:
    await login(client, await make_user("administrator"))
    today = datetime.now(UTC).date()
    r = await client.post(
        "/api/v1/reports",
        json={
            "report_type": "security_access",
            "start_date": (today - timedelta(days=30)).isoformat(),
            "end_date": today.isoformat(),
            "timezone": "UTC",
            "title": "Monthly access review",
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["title"] == "Monthly access review"
    dl = await client.get(f"/api/v1/reports/{r.json()['id']}/download")
    assert dl.content.startswith(b"%PDF-") and len(dl.content) > 10_000


async def test_soc_report_has_the_nine_sections_in_order_and_never_invents_data() -> None:
    from vexora.core.rbac.registry import ALL_PERMISSION_CODES
    from vexora.reporting.reports import soc_sections
    from vexora.reporting.reports.document import Unavailable

    today = datetime.now(UTC).date()
    p = service.resolve_period(today - timedelta(days=6), today, "Asia/Jakarta")
    async with get_sessionmaker()() as db:
        kpis, _hl, coverage, sections = await soc_sections.build(db, p, ALL_PERMISSION_CODES)
    assert [s.title for s in sections] == [
        "Alerts",
        "Cases",
        "Incidents",
        "Investigations",
        "Attack Graph",
        "Vulnerabilities",
        "Execution History",
        "Response Actions",
        "Approvals",
    ]
    by_title = {s.title: s for s in sections}
    assert not any(isinstance(b, Unavailable) for b in by_title["Execution History"].blocks)
    # Alerts exists as a module: filled from real alerts when a SIEM connector is
    # configured, otherwise an explicit "No SIEM connector" notice.
    async with get_sessionmaker()() as db:
        has_siem = "siem" in await soc_sections.configured_sources(db)
    alert_blocks = by_title["Alerts"].blocks
    if has_siem:
        assert not any(isinstance(b, Unavailable) for b in alert_blocks)
    else:
        assert isinstance(alert_blocks[0], Unavailable)
        assert "No SIEM connector" in alert_blocks[0].reason
    # Cases (evidence), Response Actions and Approvals (Phase 8/9) are real sections now.
    for title in ("Cases", "Response Actions", "Approvals"):
        assert not any(isinstance(b, Unavailable) for b in by_title[title].blocks)
    # Investigations (Phase 4) always has a real section: KPIs from the investigations table.
    assert not any(isinstance(b, Unavailable) for b in by_title["Investigations"].blocks)
    # Attack Graph (Phase 5) is built from the entity registry (empty tables still render).
    assert not any(isinstance(b, Unavailable) for b in by_title["Attack Graph"].blocks)
    assert not any(isinstance(b, Unavailable) for b in by_title["Incidents"].blocks)
    assert not any(isinstance(b, Unavailable) for b in by_title["Vulnerabilities"].blocks)
    assert [c.included for c in coverage].count(True) == (9 if has_siem else 8)
    # Modules without data show N/A, never a number.
    alerts_kpi = {k.label: k.value for k in kpis}["Alerts"]
    assert alerts_kpi.isdigit() if has_siem else alerts_kpi == "N/A"
    assert {k.label: k.value for k in kpis}["Incidents"].isdigit()


async def test_soc_report_omits_sections_beyond_reader_permissions() -> None:
    from vexora.reporting.reports import soc_sections

    status = {
        s["key"]: s["state"] for s in soc_sections.section_status(frozenset({"dashboard.read"}))
    }
    assert status["execution_history"] == "insufficient_permission"
    assert status["alerts"] == "not_available"


def test_long_callout_splits_across_pages() -> None:
    """Regression: a callout with hundreds of lines (e.g. many users without MFA) once failed
    the whole PDF with a ReportLab LayoutError."""
    from vexora.reporting.reports.document import Callout, Kpi, ReportDoc, Section
    from vexora.reporting.reports.render import render_pdf

    doc = ReportDoc(
        type_label="Security & Access Report",
        title="Long callout",
        subtitle="",
        organization="",
        period_label="",
        timezone="UTC",
        generated_at_label="",
        generated_by="test",
        report_id="r",
        kpis=[Kpi("Users", "300")],
        highlights=[],
        coverage=[],
        methodology=[],
        sections=[
            Section(
                "Access",
                None,
                [
                    Callout(
                        "Users without MFA",
                        [f"user-{i}@example.invalid" for i in range(300)],
                        "warning",
                    )
                ],
            )
        ],
    )
    pdf, pages = render_pdf(doc)
    assert pdf.startswith(b"%PDF-") and pages >= 4
