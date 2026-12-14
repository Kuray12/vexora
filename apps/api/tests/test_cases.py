"""Case management: investigated alerts always land in a case, deduplicated, with the AI report."""

from __future__ import annotations

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.core.settings.models import SystemSetting
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.investigations import auto_case
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationEntry,
)
from vexora.soc_operations.triage.settings import KEY

REPORT = {
    "assessment": "suspicious_activity",
    "summary": "TEST CASE brute force followed by a login.",
    "report": {"confidence": "medium", "timeline": [], "hypotheses": []},
    "evidence": [],
}


async def _case_of(alert_id) -> Investigation | None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        return await db.scalar(
            select(Investigation)
            .join(InvestigationAlert, InvestigationAlert.investigation_id == Investigation.id)
            .where(InvestigationAlert.alert_id == alert_id)
        )


async def test_ai_triage_and_investigation_open_one_case_with_the_report() -> None:
    run_id, _ = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == KEY))
        await db.commit()
        alert_ids = list(
            (await db.scalars(select(Alert.id).where(Alert.orchestration_run_id == run_id))).all()
        )
    assert alert_ids
    async with get_sessionmaker()() as db:
        await auto_case.from_run(
            db, run_id, "triage_analyst", {"assessment": "low_priority_review"}
        )
    assert await _case_of(alert_ids[0]) is None  # no investigation needed: no case
    async with get_sessionmaker()() as db:
        await auto_case.from_run(
            db, run_id, "triage_analyst", {"assessment": "needs_investigation"}
        )
    case = await _case_of(alert_ids[0])
    assert case is not None and case.origin == "ai" and case.assignee_id is None
    async with get_sessionmaker()() as db:  # the investigation finishes: same case, report attached
        await auto_case.from_run(db, run_id, "investigation_analyst", REPORT)
        await auto_case.from_run(db, run_id, "investigation_analyst", REPORT)  # idempotent
        entries = (
            await db.scalars(
                select(InvestigationEntry).where(
                    InvestigationEntry.investigation_id == case.id,
                    InvestigationEntry.kind == "ai_analysis",
                )
            )
        ).all()
        n_cases = await db.scalar(
            select(func.count(func.distinct(InvestigationAlert.investigation_id))).where(
                InvestigationAlert.alert_id.in_(alert_ids)
            )
        )
    assert len(entries) == 1 and entries[0].data["assessment"] == "suspicious_activity"
    assert n_cases == 1
    async with get_sessionmaker()() as db:  # switched off: nothing happens
        db.add(SystemSetting(key=KEY, value={"auto_case": False}))
        await db.commit()
        try:
            run2, _ = await make_run_with_alerts(n_related=0)
            assert (
                await auto_case.from_run(
                    db, run2, "triage_analyst", {"assessment": "needs_investigation"}
                )
                is None
            )
            other = (
                await db.scalars(select(Alert.id).where(Alert.orchestration_run_id == run2))
            ).all()
            assert await _case_of(other[0]) is None
        finally:
            await db.execute(delete(SystemSetting).where(SystemSetting.key == KEY))
            await db.commit()


async def test_analyst_investigating_opens_case_and_queue_api(app) -> None:  # type: ignore[no-untyped-def]
    _, ids = await make_run_with_alerts(n_related=0)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        u = await make_user("soc_analyst_l2")
        await login(c, u)
        r = await c.patch(f"/api/v1/alerts/{ids[0]}/status", json={"status": "investigating"})
        assert r.status_code == 200, r.text
        case = await _case_of(ids[0])
        assert case is not None and case.origin == "analyst" and case.assignee_id == u.id
        q = (
            await c.get("/api/v1/investigations", params={"origin": "analyst", "mine": True})
        ).json()
        assert any(i["id"] == str(case.id) and i["origin"] == "analyst" for i in q["items"])
        stats = (await c.get("/api/v1/investigations/stats")).json()
        assert {"active", "unassigned", "high_or_critical", "automatic", "opened_24h"} <= set(
            stats["queue"]
        )
        b = await c.post("/api/v1/investigations/auto/backfill", params={"days": 1})
        assert b.status_code == 200 and {"cases_created", "alerts_scanned"} <= set(b.json())
        assert await _case_of(ids[0]) is not None  # still exactly in its case after the backfill


async def test_ai_verdict_concludes_confident_cases_and_never_overrides_an_analyst(app) -> None:  # type: ignore[no-untyped-def]
    from vexora.soc_operations.investigations import ai_verdict

    async def case_for() -> Investigation:
        run_id, _ = await make_run_with_alerts(n_related=0)
        async with get_sessionmaker()() as db:
            await auto_case.from_run(
                db, run_id, "triage_analyst", {"assessment": "needs_investigation"}
            )
            ids = (
                await db.scalars(select(Alert.id).where(Alert.orchestration_run_id == run_id))
            ).all()
        c = await _case_of(ids[0])
        assert c is not None
        return c

    tp = {
        "verdict": "true_positive",
        "confidence": "high",
        "verdict_rationale": "Failed logins then a success from the same IP [A1][A2].",
        "summary": "s",
    }
    async with get_sessionmaker()() as db:
        db.add(SystemSetting(key=KEY, value={"ai_conclude": "confident"}))
        await db.commit()
    try:
        c = await case_for()
        async with get_sessionmaker()() as db:
            inv = await db.get(Investigation, c.id)
            assert await ai_verdict.apply(db, inv, tp) == "concluded"
            await db.commit()
            inv = await db.get(Investigation, c.id)
            assert (
                inv.status == "concluded"
                and inv.verdict == "true_positive"
                and inv.verdict_source == "ai"
            )
            assert inv.conclusion.startswith("[AI] Failed logins")
            alerts_open = await db.scalar(
                select(func.count())
                .select_from(Alert)
                .join(InvestigationAlert, InvestigationAlert.alert_id == Alert.id)
                .where(
                    InvestigationAlert.investigation_id == c.id,
                    Alert.status.in_(("resolved", "false_positive")),
                )
            )
            assert alerts_open == 0  # the AI never closes alerts

        low = await case_for()
        async with get_sessionmaker()() as db:
            inv = await db.get(Investigation, low.id)
            assert await ai_verdict.apply(db, inv, {**tp, "confidence": "low"}) == "kept_open"
            assert await ai_verdict.apply(db, inv, {**tp, "verdict": "inconclusive"}) == "kept_open"
            await db.commit()
            inv = await db.get(Investigation, low.id)
            assert inv.status == "in_progress" and inv.verdict is None

        # the analyst confirms or changes the AI verdict; an analyst verdict is never replaced
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as cl:
            await login(cl, await make_user("soc_analyst_l2"))
            r = await cl.post(
                f"/api/v1/investigations/{c.id}/conclude",
                json={
                    "verdict": "benign",
                    "conclusion": "Scheduled admin maintenance, confirmed.",
                    "apply_to_alerts": False,
                },
            )
            assert r.status_code == 200, r.text
        async with get_sessionmaker()() as db:
            inv = await db.get(Investigation, c.id)
            assert inv.verdict == "benign" and inv.verdict_source == "analyst"
            inv.status = "in_progress"  # reopened
            await db.commit()
            assert await ai_verdict.apply(db, inv, tp) == "skipped"

        off = await case_for()
        async with get_sessionmaker()() as db:
            row = await db.get(SystemSetting, KEY)
            row.value = {"ai_conclude": "off"}
            await db.commit()
            inv = await db.get(Investigation, off.id)
            assert await ai_verdict.apply(db, inv, tp) == "kept_open"
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(SystemSetting).where(SystemSetting.key == KEY))
            await db.commit()


async def test_new_alerts_reopen_an_ai_concluded_case_but_not_an_analyst_one() -> None:
    """Dedup: one attack, one case. An AI conclusion is reopened by new related alerts;
    an analyst's decision is final, so later alerts start a new case."""
    import uuid as _uuid

    from vexora.soc_operations.investigations import ai_verdict

    run_id, _ = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        await db.execute(delete(SystemSetting).where(SystemSetting.key == KEY))
        await db.commit()
        await auto_case.from_run(
            db, run_id, "triage_analyst", {"assessment": "needs_investigation"}
        )
        first = await db.scalar(select(Alert).where(Alert.orchestration_run_id == run_id))
    case = await _case_of(first.id)
    assert case is not None

    async def sibling() -> _uuid.UUID:
        async with get_sessionmaker()() as db:
            src = await db.get(Alert, first.id)
            data = {c.name: getattr(src, c.name) for c in Alert.__table__.columns}
            tag = _uuid.uuid4().hex[:8]
            data |= {
                "id": _uuid.uuid4(),
                "source_event_id": f"sib-{tag}",
                "source_ref": f"sib/{tag}",
                "orchestration_run_id": None,
            }
            db.add(Alert(**data))
            await db.commit()
            return data["id"]

    tp = {
        "verdict": "true_positive",
        "confidence": "high",
        "verdict_rationale": "x [A1]",
        "summary": "s",
    }
    async with get_sessionmaker()() as db:
        inv = await db.get(Investigation, case.id)
        assert await ai_verdict.apply(db, inv, tp) == "concluded"
        await db.commit()
    later = await sibling()
    async with get_sessionmaker()() as db:
        got = await auto_case.ensure_case(db, [later], origin="ai", reason="more alerts")
        assert got == case.id  # same attack, same case
        inv = await db.get(Investigation, case.id)
        assert inv.status == "in_progress" and inv.verdict is None and inv.verdict_source is None
        note = await db.scalar(
            select(InvestigationEntry).where(
                InvestigationEntry.investigation_id == case.id,
                InvestigationEntry.kind == "status_change",
            )
        )
        assert note is not None and note.body.startswith("Reopened automatically")
        inv.status, inv.verdict, inv.verdict_source = "concluded", "true_positive", "analyst"
        await db.commit()
    after_analyst = await sibling()
    async with get_sessionmaker()() as db:
        other = await auto_case.ensure_case(db, [after_analyst], origin="ai", reason="more")
        assert other is not None and other != case.id  # an analyst decision is final
