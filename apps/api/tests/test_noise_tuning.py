"""False-positive reduction (analytic exclusions) and noise tuning suggestions."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.triage.models import TriagePattern
from vexora.threat_intelligence.detection import analytics
from vexora.threat_intelligence.detection.models import AnalyticRule


def _rule(group_by: list[str], exclude: dict[str, list[str]] | None = None) -> AnalyticRule:
    return AnalyticRule(
        key="t",
        definition={"group_by": group_by, "defaults": {"threshold": 5}},
        params={"exclude": exclude} if exclude else {},
    )


def test_skip_reason_exclusions_and_placeholders() -> None:
    r = _rule(["src_ip"], {"src_ip": ["10.0.0.0/8", "192.0.2.7"]})
    g = lambda v: analytics.Group({"src_ip": v}, 20, None, None, None)  # noqa: E731
    assert analytics.skip_reason(r, g("10.20.30.40")) == "excluded"
    assert analytics.skip_reason(r, g("192.0.2.7")) == "excluded"
    assert analytics.skip_reason(r, g("203.0.113.9")) is None
    assert analytics.skip_reason(r, g("-")) == "placeholder"
    assert analytics.skip_reason(r, g("")) == "placeholder"
    u = _rule(["user"], {"user": ["svc_*", "Backup"]})
    gu = lambda v: analytics.Group({"user": v}, 20, None, None, None)  # noqa: E731
    assert analytics.skip_reason(u, gu("SVC_web")) == "excluded"
    assert analytics.skip_reason(u, gu("backup")) == "excluded"
    assert analytics.skip_reason(u, gu("alice")) is None
    assert analytics.effective(r) == {"threshold": 5}  # exclusions are not numeric params
    assert analytics.validate_exclusion("src_ip", "not-an-ip")
    assert analytics.validate_exclusion("user", "**")
    assert analytics.validate_exclusion("src_ip", "2001:db8::/32") is None


async def _alert(rule_id: str, asset: str, **kw: Any) -> None:
    tag = uuid.uuid4().hex[:10]
    async with get_sessionmaker()() as db:
        db.add(
            Alert(
                id=uuid.uuid4(),
                connector_id=None,
                source_vendor="wazuh",
                source_product="wazuh-indexer",
                source_event_id=f"NT-{tag}",
                source_ref=f"nt/{tag}",
                source_alert_id=None,
                event_time=utcnow(),
                event_time_raw=None,
                severity=kw.get("severity", "low"),
                source_severity="level 3",
                source_level=3,
                title=f"Noise test {rule_id}",
                rule_id=rule_id,
                rule_groups=[],
                category="other",
                signals=[],
                mitre_techniques=[],
                mitre_tactics=[],
                entities=[],
                asset=asset,
                raw={},
                status=kw.get("status", "new"),
                triage_method=kw.get("triage_method"),
            )
        )
        await db.commit()


async def test_exclusions_api(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await analytics.sync_pack(db)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(l2, await make_user("soc_analyst_l2"))
        rows = {r["key"]: r for r in (await eng.get("/api/v1/detection/analytics")).json()}
        bf = rows["vx-auth-bruteforce-source"]
        assert bf["excludable"] == ["src_ip"] and bf["exclusions"] == {}
        url = f"/api/v1/detection/analytics/{bf['id']}/exclusions"
        assert (await l2.put(url, json={"src_ip": ["10.0.0.0/8"]})).status_code == 403
        bad = await eng.put(url, json={"src_ip": ["nope"], "user": ["svc_*"]})
        assert bad.status_code == 422 and "not a grouping field" in bad.text
        r = await eng.put(url, json={"src_ip": ["10.0.0.0/8", " 192.0.2.7 ", "10.0.0.0/8"]})
        assert r.status_code == 200
        assert r.json()["exclusions"] == {"src_ip": ["10.0.0.0/8", "192.0.2.7"]}
        # tuning a parameter and resetting keep the exclusions
        await eng.patch(f"/api/v1/detection/analytics/{bf['id']}/params", json={"threshold": 30})
        r = await eng.post(f"/api/v1/detection/analytics/{bf['id']}/reset")
        assert r.json()["params"]["threshold"] == 10 and r.json()["exclusions"]["src_ip"]
        noise = rows["vx-noise-alert-flood"]
        assert noise["kind"] == "noise" and noise["mapping"] == {}
        assert noise["for_my_siem"]["runnable"] is True
        r = await eng.put(f"/api/v1/detection/analytics/{noise['id']}/exclusions", json={})
        assert r.status_code == 422
        assert (await eng.put(url, json={})).json()["exclusions"] == {}


async def test_noise_scan_suggests_and_analyst_applies(app) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:6]
    flood, fp, noisy = f"T-FLOOD-{tag}", f"T-FP-{tag}", f"T-NOISY-{tag}"
    for _ in range(6):
        await _alert(flood, f"web-{tag}")
        await _alert(noisy, f"n-{uuid.uuid4().hex[:4]}", triage_method="below_threshold")
    for _ in range(5):
        await _alert(fp, f"db-{tag}", status="false_positive")
    await _alert(fp, f"db-{tag}", status="false_positive", severity="critical")  # not counted
    async with get_sessionmaker()() as db:
        await analytics.sync_pack(db)
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(l2, await make_user("soc_analyst_l2"))
        await login(l1, await make_user("soc_analyst_l1"))
        rows = {r["key"]: r for r in (await eng.get("/api/v1/detection/analytics")).json()}
        for key, params in (
            ("vx-noise-alert-flood", {"min_alerts": 6}),
            ("vx-noise-noisy-rule", {"min_alerts": 6}),
        ):
            r = await eng.patch(
                f"/api/v1/detection/analytics/{rows[key]['id']}/params", json=params
            )
            assert r.status_code == 200, r.text
        for key in ("vx-noise-alert-flood", "vx-noise-repeated-fp", "vx-noise-noisy-rule"):
            r = await eng.post(  # other tests disable every analytic; no SIEM needed here
                f"/api/v1/detection/analytics/{rows[key]['id']}/enabled", json={"enabled": True}
            )
            assert r.status_code == 200 and r.json()["enabled"], r.text
        assert (await l1.post("/api/v1/detection/tuning/scan")).status_code == 403
        assert (await l2.post("/api/v1/detection/tuning/scan")).status_code == 200
        items = (await l2.get("/api/v1/detection/tuning")).json()
        mine = {
            (s["analytic"]["key"], s["rule_id"]): s for s in items if tag in (s["rule_id"] or "")
        }
        f = mine[("vx-noise-alert-flood", flood)]
        assert f["action"] == "pattern" and f["detail"]["alerts"] == 6
        assert f["proposal"]["criteria"] == {"rule_id": flood, "asset": f"web-{tag}"}
        rf = mine[("vx-noise-repeated-fp", fp)]
        assert rf["detail"]["false_positives"] == 5 and rf["detail"]["closed"] == 5
        nz = mine[("vx-noise-noisy-rule", noisy)]
        assert nz["action"] == "review" and nz["detail"]["where"] == "siem"
        assert ("vx-noise-alert-flood", noisy) not in mine  # assets differ: no flood per asset

        # an engineer without alerts.close cannot create a pattern
        assert (await eng.post(f"/api/v1/detection/tuning/{rf['id']}/apply")).status_code == 403
        r = await l2.post(f"/api/v1/detection/tuning/{rf['id']}/apply")
        assert r.status_code == 200 and r.json()["status"] == "applied"
        async with get_sessionmaker()() as db:
            pat = await db.get(TriagePattern, uuid.UUID(r.json()["pattern_id"]))
            assert pat is not None and pat.origin == "tuning" and pat.verdict == "false_positive"
            assert pat.criteria == {"rule_id": fp, "asset": f"db-{tag}"}
            assert pat.expires_at is not None
            assert timedelta(days=29) < pat.expires_at - utcnow() <= timedelta(days=30)
        assert (await l2.post(f"/api/v1/detection/tuning/{rf['id']}/apply")).status_code == 409
        assert (await l2.post(f"/api/v1/detection/tuning/{nz['id']}/apply")).status_code == 409
        assert (await l2.post(f"/api/v1/detection/tuning/{nz['id']}/dismiss")).status_code == 200

        # a later scan refreshes numbers but never reopens applied or dismissed suggestions
        await l2.post("/api/v1/detection/tuning/scan")
        still_open = {s["id"] for s in (await l2.get("/api/v1/detection/tuning")).json()}
        assert rf["id"] not in still_open and nz["id"] not in still_open and f["id"] in still_open
        applied = (await l2.get("/api/v1/detection/tuning", params={"status": "applied"})).json()
        assert rf["id"] in {s["id"] for s in applied}
        # noise analytics never query a SIEM and are not counted as detection analytics
        async with get_sessionmaker()() as db:
            kinds = set(
                (
                    await db.scalars(
                        select(AnalyticRule.kind).where(AnalyticRule.key.like("vx-noise-%"))
                    )
                ).all()
            )
            assert kinds == {"noise"}
