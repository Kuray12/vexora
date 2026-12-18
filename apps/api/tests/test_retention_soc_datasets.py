"""Retention of cases, incidents, response actions and operational logs.

Data is removed from the outside in: nothing still referenced by a kept incident, case or
pending reversal disappears. All rows are SYNTHETIC TEST FIXTURES.
"""

from __future__ import annotations

import gzip
import json
import secrets
import uuid
from datetime import timedelta
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from tests.test_storage import bucket  # noqa: F401  (fixture)
from vexora.ai_intelligence.llm.models import AIInvocation
from vexora.automation.response.models import ResponseAction
from vexora.core.archive import RetentionArchive
from vexora.core.settings.service import RetentionSettings
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.storage.models import StoredObject
from vexora.soc_operations.incidents.models import (
    Incident,
    IncidentEntry,
    IncidentEvidence,
    IncidentLink,
)
from vexora.soc_operations.investigations.models import Investigation

PERIODS = ("case_days", "incident_days", "response_action_days", "operational_days")


def _ago(days: int) -> Any:
    return utcnow() - timedelta(days=days)


def _number() -> int:
    return 10_000_000 + secrets.randbelow(1_990_000_000)


async def _case(days_old: int, status: str = "concluded") -> uuid.UUID:
    cid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            Investigation(
                id=cid,
                number=_number(),
                title="TEST retention case",
                status=status,
                severity="medium",
                created_at=_ago(days_old),
                updated_at=_ago(days_old),
            )
        )
        await db.commit()
    return cid


async def _incident(closed_days_ago: int, *, status: str = "closed") -> uuid.UUID:
    iid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            Incident(
                id=iid,
                number=_number(),
                title="TEST retention incident",
                severity="high",
                priority="P3",
                category="other",
                status=status,
                escalation_level=0,
                detected_at=_ago(closed_days_ago + 5),
                closed_at=_ago(closed_days_ago) if status == "closed" else None,
                created_at=_ago(closed_days_ago + 5),
                updated_at=_ago(closed_days_ago),
            )
        )
        await db.flush()
        db.add(IncidentEntry(incident_id=iid, kind="note", body="TEST timeline entry"))
        await db.commit()
    return iid


async def _link(incident_id: uuid.UUID, kind: str, ref: uuid.UUID) -> None:
    async with get_sessionmaker()() as db:
        db.add(IncidentLink(incident_id=incident_id, kind=kind, ref_id=ref))
        await db.commit()


async def _action(days_old: int, **kw: Any) -> uuid.UUID:
    aid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            ResponseAction(
                id=aid,
                capability="network.block_ip",
                connector_name="TEST fw",
                vendor="test",
                target_type="ip",
                target="203.0.113.9",
                params={},
                plan={"summary": "x", "calls": []},
                plan_sha256="0" * 64,
                dedupe_key=uuid.uuid4().hex,
                status=kw.pop("status", "succeeded"),
                reason="TEST reason",
                requested_by_label="tester",
                created_at=_ago(days_old),
                **kw,
            )
        )
        await db.commit()
    return aid


async def _invocation(days_old: int) -> uuid.UUID:
    iid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            AIInvocation(
                id=iid,
                provider_name="TEST",
                provider_kind="ollama",
                model="test",
                task="triage",
                status="succeeded",
                attempts=1,
                prompt_sha256="0" * 64,
                prompt_chars=1,
                pseudonymized=True,
                entities_masked=0,
                created_at=_ago(days_old),
            )
        )
        await db.commit()
    return iid


async def _exists(model: Any, id_: uuid.UUID) -> bool:
    async with get_sessionmaker()() as db:
        return await db.get(model, id_) is not None


async def _patch(c: AsyncClient, **values: Any) -> dict[str, Any]:
    r = await c.patch("/api/v1/settings", json={"retention": values})
    assert r.status_code == 200, r.text
    return r.json()["retention"]


def test_recommended_defaults_for_the_new_periods() -> None:
    r = RetentionSettings()
    assert (r.case_days, r.incident_days, r.response_action_days, r.operational_days) == (
        365,
        730,
        730,
        90,
    )


async def test_delete_mode_keeps_what_is_still_referenced(app) -> None:  # type: ignore[no-untyped-def]
    old_case = await _case(400)
    open_case = await _case(400, status="in_progress")
    linked_case = await _case(400)
    kept_incident = await _incident(10)
    old_incident = await _incident(800)  # archive-only: never deleted without the archive
    await _link(kept_incident, "investigation", linked_case)

    old_action = await _action(800)
    pending_unblock = await _action(800, expires_at=utcnow() + timedelta(hours=2))

    old_call = await _invocation(120)
    new_call = await _invocation(5)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        before = (await adm.get("/api/v1/settings")).json()["retention"]
        await _patch(
            adm,
            case_days=365,
            incident_days=730,
            response_action_days=730,
            operational_days=90,
            archive_to_storage=False,
        )
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert out["cases"] >= 1 and out["response_actions"] >= 1
            assert "incidents" not in out  # never without the archive
            assert not await _exists(Investigation, old_case)
            assert await _exists(Investigation, open_case)  # not concluded
            assert await _exists(Investigation, linked_case)  # held by a kept incident
            assert await _exists(Incident, old_incident)
            assert not await _exists(ResponseAction, old_action)
            assert await _exists(ResponseAction, pending_unblock)  # reversal still due
            assert not await _exists(AIInvocation, old_call)
            assert await _exists(AIInvocation, new_call)
        finally:
            await _patch(adm, **{k: before[k] for k in PERIODS})


async def test_action_on_a_kept_incident_alert_is_kept(app) -> None:  # type: ignore[no-untyped-def]
    from tests.test_ai import make_run_with_alerts

    _, ids = await make_run_with_alerts(n_related=1)
    incident = await _incident(10)
    await _link(incident, "alert", ids[0])
    action = await _action(800, alert_id=ids[0])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        before = (await adm.get("/api/v1/settings")).json()["retention"]
        await _patch(adm, response_action_days=730, archive_to_storage=False)
        try:
            await adm.post("/api/v1/settings/retention/run")
            assert await _exists(ResponseAction, action)
        finally:
            await _patch(adm, **{k: before[k] for k in PERIODS})


async def test_archive_mode_moves_closed_incidents_without_evidence(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    c, _ = bucket
    plain = await _incident(800)
    with_evidence = await _incident(800)
    async with get_sessionmaker()() as db:
        obj = StoredObject(
            purpose="evidence",
            backend="database",
            size=4,
            sha256="0" * 64,
            content_type="text/plain",
            encrypted=False,
            data=b"TEST",
            created_by_label="tester",
        )
        db.add(obj)
        await db.flush()
        db.add(
            IncidentEvidence(
                incident_id=with_evidence,
                object_id=obj.id,
                filename="test.txt",
                size=4,
                sha256="0" * 64,
                content_type="text/plain",
                uploaded_by_label="tester",
            )
        )
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("super_admin"))
        before = (await adm.get("/api/v1/settings")).json()["retention"]
        await _patch(adm, incident_days=730, archive_to_storage=True)
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert out["incidents"] >= 1 and out["archived_to"] == c.name
            assert not await _exists(Incident, plain)
            assert await _exists(Incident, with_evidence)  # evidence is immutable
            listed = (await adm.get("/api/v1/settings/retention/archives")).json()["items"]
            item = next(i for i in listed if i["dataset"] == "incidents")
            r = await adm.get(f"/api/v1/settings/retention/archives/{item['id']}/download")
            assert r.status_code == 200
            lines = gzip.decompress(r.content).decode().splitlines()
            rows = [json.loads(x) for x in lines[1:]]
            mine = next(x for x in rows if x["id"] == str(plain))
            assert [e["body"] for e in mine["entries"]] == ["TEST timeline entry"]
        finally:
            await _patch(adm, archive_to_storage=False, **{k: before[k] for k in PERIODS})
            async with get_sessionmaker()() as db:
                await db.execute(
                    delete(RetentionArchive).where(RetentionArchive.provider == c.name)
                )
                await db.commit()


async def test_open_alerts_of_a_removed_case_follow_its_verdict(app) -> None:  # type: ignore[no-untyped-def]
    from tests.test_ai import make_run_with_alerts
    from vexora.soc_operations.alerts.models import Alert
    from vexora.soc_operations.investigations.models import InvestigationAlert

    _, ids = await make_run_with_alerts(n_related=3)
    only_case, in_incident, in_other_case = ids[0], ids[1], ids[2]
    fp_case = await _case(400)
    other_case = await _case(5)  # recent: kept
    incident = await _incident(10)
    await _link(incident, "alert", in_incident)
    async with get_sessionmaker()() as db:
        inv = await db.get(Investigation, fp_case)
        assert inv is not None
        inv.verdict = "false_positive"
        inv.updated_at = _ago(400)
        db.add_all(
            [
                InvestigationAlert(investigation_id=fp_case, alert_id=a)
                for a in (only_case, in_incident, in_other_case)
            ]
            + [InvestigationAlert(investigation_id=other_case, alert_id=in_other_case)]
        )
        for a in ids:  # the case was concluded without "apply to alerts"
            row = await db.get(Alert, a)
            assert row is not None
            row.status = "triaged"
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        before = (await adm.get("/api/v1/settings")).json()["retention"]
        await _patch(adm, case_days=365, archive_to_storage=False)
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert out["case_alerts_closed"] >= 1
            assert not await _exists(Investigation, fp_case)
            async with get_sessionmaker()() as db:
                a = await db.get(Alert, only_case)
                assert a is not None and a.status == "false_positive"
                assert "data retention" in (a.status_reason or "")
                b = await db.get(Alert, in_incident)
                assert b is not None and b.status == "triaged"  # its incident still holds it
                c = await db.get(Alert, in_other_case)
                assert c is not None and c.status == "triaged"  # still in a kept case
        finally:
            await _patch(adm, **{k: before[k] for k in PERIODS})
