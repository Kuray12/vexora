"""Auto Triage pipeline: pattern memory at ingest, safety rules, API."""

from __future__ import annotations

import uuid
from datetime import timedelta

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from tests.conftest import login, make_user
from tests.test_integrations import (  # noqa: F401  (fixture re-used)
    DOCS,
    FakeIndexer,
    _stub_probe_for_fixture_hosts,
    adapter_for,
    make_connector,
)
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as connectors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.triage import service
from vexora.soc_operations.triage.models import TriagePattern

A = {
    "rule_id": "5712",
    "title": "sshd: brute force trying to get access",
    "asset": "web-01",
    "source_vendor": "wazuh",
    "severity": "medium",
    "entities": [{"type": "ip", "value": "192.0.2.7"}],
}


def pat(
    verdict: str, enabled: bool = True, expires: int | None = None, **crit: str
) -> TriagePattern:
    return TriagePattern(
        id=uuid.uuid4(),
        name=f"p-{verdict}",
        verdict=verdict,
        criteria=crit,
        enabled=enabled,
        expires_at=utcnow() + timedelta(days=expires) if expires is not None else None,
    )


def test_matching_rules() -> None:
    assert service.matches({"rule_id": "5712", "asset": "web-*"}, A)
    assert not service.matches({"rule_id": "5712", "asset": "db-*"}, A)
    assert service.matches({"title_contains": "BRUTE force", "entity": "192.0.2.7"}, A)
    assert not service.matches({}, A)
    assert service.validate({"asset": "web-01"}) == [
        "a pattern needs a rule ID or a title fragment"
    ]
    assert service.validate({"title_contains": "ab"})


def test_decide_safety_rules() -> None:
    fp = pat("false_positive", rule_id="5712")
    tp = pat("true_positive", rule_id="5712", entity="192.0.2.7")
    assert service.decide([fp, tp], A) is tp  # true positives win
    assert service.decide([fp], A) is fp
    assert service.decide([fp], A | {"severity": "critical"}) is None  # never auto-close critical
    assert service.decide([pat("false_positive", enabled=False, rule_id="5712")], A) is None
    assert service.decide([pat("false_positive", expires=-1, rule_id="5712")], A) is None


async def test_ingest_applies_patterns_and_records_the_stage() -> None:
    c = await make_connector()
    fp_id, tp_id = uuid.uuid4(), uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add_all(
            [
                TriagePattern(
                    id=fp_id,
                    name="TEST ssh noise",
                    verdict="false_positive",
                    criteria={"rule_id": "5712", "asset": "test-host-01"},
                    created_at=utcnow(),
                    updated_at=utcnow(),
                ),
                TriagePattern(
                    id=tp_id,
                    name="TEST always look",
                    verdict="true_positive",
                    criteria={"rule_id": "5501"},
                    created_at=utcnow(),
                    updated_at=utcnow(),
                ),
            ]
        )
        await db.commit()
    try:
        async with get_sessionmaker()() as db:
            conn = await db.get(Connector, c.id)
            job = await connectors.sync(db, conn, adapter=adapter_for(FakeIndexer(DOCS)))
        assert job.status == "succeeded" and job.inserted == 3
        # 5712 auto-closed, 5501 (low, below threshold) forced to AI triage, 40112 normal
        assert job.runs_created == 2
        async with get_sessionmaker()() as db:
            rows = {
                a.rule_id: a
                for a in (await db.scalars(select(Alert).where(Alert.connector_id == c.id))).all()
            }
            assert rows["5712"].status == "false_positive"
            assert (
                rows["5712"].triage_method == "fp_pattern"
                and rows["5712"].triage_pattern_id == fp_id
            )
            assert rows["5712"].orchestration_run_id is None
            assert "known false positive" in (rows["5712"].status_reason or "")
            assert rows["5501"].triage_method == "tp_pattern" and rows["5501"].orchestration_run_id
            assert rows["40112"].triage_method == "orchestrated"
            hits = {
                p.id: p.hits
                for p in (
                    await db.scalars(
                        select(TriagePattern).where(TriagePattern.id.in_([fp_id, tp_id]))
                    )
                ).all()
            }
            assert hits == {fp_id: 1, tp_id: 1}
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(TriagePattern).where(TriagePattern.id.in_([fp_id, tp_id])))
            await db.commit()


async def test_triage_api_overview_preview_patterns_and_rbac(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as viewer,
    ):
        await login(l2, await make_user("soc_analyst_l2"))
        await login(viewer, await make_user("viewer"))
        ov = (await l2.get("/api/v1/triage/overview", params={"days": 7})).json()
        assert [s["key"] for s in ov["stages"]] == [
            "ingest",
            "patterns",
            "threshold",
            "ai_triage",
            "escalation",
        ]
        assert ov["received"] >= 0 and "fp_pattern" in ov["methods"]
        hist = (await l2.get("/api/v1/triage/history")).json()
        assert isinstance(hist, list) and all("prescore" in h for h in hist)
        bad = await l2.post(
            "/api/v1/triage/patterns/preview",
            json={"verdict": "false_positive", "criteria": {"asset": "x"}},
        )
        assert bad.status_code == 422
        pv = (
            await l2.post(
                "/api/v1/triage/patterns/preview",
                json={"verdict": "false_positive", "criteria": {"rule_id": "5712"}},
            )
        ).json()
        assert pv["matched_7d"] >= 0 and "would_close" in pv and pv["capped"] is False
        wild = await l2.post(
            "/api/v1/triage/patterns/preview",
            json={
                "verdict": "true_positive",
                "criteria": {
                    "title_contains": "100%_sure",
                    "asset": "web-*",
                    "entity": "192.0.2.7",
                },
            },
        )
        assert wild.status_code == 200 and wild.json()["would_close"] == 0
        body = {
            "name": "TEST api pattern",
            "verdict": "false_positive",
            "criteria": {"rule_id": "TEST-NEVER-MATCHES"},
            "expires_in_days": 30,
        }
        r = await l2.post("/api/v1/triage/patterns", json=body)
        assert r.status_code == 201, r.text
        pid = r.json()["id"]
        assert r.json()["expires_at"]
        assert (await viewer.post("/api/v1/triage/patterns", json=body)).status_code == 403
        up = await l2.put(f"/api/v1/triage/patterns/{pid}", json=body | {"enabled": False})
        assert up.json()["enabled"] is False
        assert any(p["id"] == pid for p in (await l2.get("/api/v1/triage/patterns")).json())
        assert (await l2.delete(f"/api/v1/triage/patterns/{pid}")).status_code == 204


async def test_prescore_promotion_and_auto_ticket() -> None:
    from vexora.core.settings.models import SystemSetting
    from vexora.soc_operations.incidents.models import Incident
    from vexora.soc_operations.triage import auto_ticket, prescore
    from vexora.soc_operations.triage.settings import KEY

    base = {
        "rule_id": "TEST-PS-1",
        "asset": f"ps-{uuid.uuid4().hex[:6]}",
        "severity": "low",
        "entities": [],
        "mitre_tactics": ["Credential Access"],
    }
    async with get_sessionmaker()() as db:
        (s1, why1), (s2, _) = await prescore.batch(db, [base, base | {"severity": "critical"}])
    assert s1 == 15 + 20 + 10 and any("first time" in w for w in why1)
    assert s2 > s1 and all(0 <= s <= 100 for s in (s1, s2))

    c = await make_connector(min_sev="high")
    # Scores depend on how often each rule already fired in the last 7 days (fixture timestamps
    # are fixed), so pick the promotion threshold from the real scores: 5712 (medium) always
    # scores 15 above 5501 (low), same rarity and tactics.
    fake = adapter_for(FakeIndexer(DOCS))
    norm = {
        a.rule_id: {k: v for k, v in a.__dict__.items() if k != "extra"}
        for a in (fake.normalize(e) for e in (await fake.fetch_page(0, None, 100)).events)
    }
    async with get_sessionmaker()() as db:
        (s5501, _), (s5712, _) = await prescore.batch(db, [norm["5501"], norm["5712"]])
    threshold = max(40, s5501 + 1)
    assert s5712 >= threshold, (s5501, s5712)
    async with get_sessionmaker()() as db:
        db.add(SystemSetting(key=KEY, value={"promote_prescore": threshold, "auto_ticket": "off"}))
        await db.commit()
    try:
        async with get_sessionmaker()() as db:
            conn = await db.get(Connector, c.id)
            job = await connectors.sync(db, conn, adapter=adapter_for(FakeIndexer(DOCS)))
        async with get_sessionmaker()() as db:
            rows = {
                a.rule_id: a
                for a in (await db.scalars(select(Alert).where(Alert.connector_id == c.id))).all()
            }
            # level 10 (medium) is below the 'high' threshold but rare + first time -> promoted
            assert rows["5712"].triage_method == "prescore" and rows["5712"].orchestration_run_id
            assert rows["5712"].prescore >= threshold and rows["5712"].prescore_reasons
            assert rows["5501"].triage_method == "below_threshold"  # below the threshold
            assert job.runs_created == 2
            run_id = rows["40112"].orchestration_run_id
            out = {
                "assessment": "needs_investigation",
                "summary": "Brute force then success.",
                "ai_assessment": {"verdict": "suspicious", "confidence": "high"},
            }
            assert await auto_ticket.maybe_open(db, run_id, out) is None  # off by default
            row = await db.get(SystemSetting, KEY)
            row.value = {"auto_ticket": "confident", "auto_ticket_min_severity": "high"}
            await db.commit()
            iid = await auto_ticket.maybe_open(db, run_id, out)
            assert iid is not None
            inc = await db.get(Incident, iid)
            assert inc.title.startswith("[Auto-triage]") and inc.created_by_id is None
            again = await auto_ticket.maybe_open(db, run_id, out)  # same asset, 24 h: linked
            assert again == iid
            low = {**out, "ai_assessment": {"verdict": "suspicious", "confidence": "medium"}}
            row.value = {"auto_ticket": "confident"}
            await db.commit()
            assert await auto_ticket.maybe_open(db, rows["5712"].orchestration_run_id, low) is None
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(delete(SystemSetting).where(SystemSetting.key == KEY))
            await db.commit()
