"""Built-in Sigma library: import, enable/disable, scheduled runner (mock Wazuh), coverage."""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from tests.conftest import SYSTEM, login, make_user
from tests.test_integrations import _stub_probe_for_fixture_hosts  # noqa: F401
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors import vendors
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.threat_intelligence.detection import library, runner
from vexora.threat_intelligence.detection.models import DetectionHit, DetectionRun, SigmaLibraryRule

SYSMON = """title: Suspicious Whoami Priv {tag}
id: {id}
status: test
description: whoami /priv
author: Jane Analyst
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
level: high
tags:
    - attack.discovery
    - attack.t1033
"""
KEYWORD = """title: PwnKit Keyword {tag}
id: {id}
status: experimental
author: John Doe, Foo Bar
logsource:
    product: linux
detection:
    keywords:
        - 'pkexec'
    condition: keywords
level: critical
tags:
    - attack.privilege-escalation
    - attack.t1068
"""
AUDITD = """title: Auditd Thing {tag}
id: {id}
status: test
author: A
logsource:
    product: linux
    service: auditd
detection:
    selection:
        type: EXECVE
        a0: nc
    condition: selection
level: medium
"""
MACOS = """title: Mac Thing {tag}
id: {id}
status: test
author: B
logsource:
    product: macos
    category: process_creation
detection:
    selection:
        Image|endswith: '/osascript'
    condition: selection
level: low
"""
DEPRECATED = """title: Old {tag}
id: {id}
status: deprecated
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 1
    condition: selection
"""


def make_zip(tmp: Path, tag: str, ids: dict[str, str]) -> Path:
    p = tmp / f"rules-{tag}.zip"
    with zipfile.ZipFile(p, "w") as z:
        for key, tpl in (
            ("sysmon", SYSMON),
            ("keyword", KEYWORD),
            ("auditd", AUDITD),
            ("macos", MACOS),
            ("old", DEPRECATED),
        ):
            z.writestr(f"rules/{key}.yml", tpl.format(tag=tag, id=ids[key]))
        z.writestr("rules/broken.yml", "title: x\ndetection: [")
        z.writestr("version.txt", "test")
    return p


@pytest.fixture
def bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    tag = uuid.uuid4().hex[:6]
    ids = {k: str(uuid.uuid4()) for k in ("sysmon", "keyword", "auditd", "macos", "old")}
    zp = make_zip(tmp_path, tag, ids)
    release = f"rTEST-{tag}"
    real_manifest = library.manifest

    def fake_manifest(source: str = "sigmahq") -> dict[str, Any]:
        if source != "sigmahq":
            return real_manifest(source)
        return {
            **real_manifest(source),
            "release": release,
            "commit": "abc123",
            "source": "x",
        }

    monkeypatch.setattr(library, "manifest", fake_manifest)
    real = library.parse_bundle
    monkeypatch.setattr(
        library,
        "parse_bundle",
        lambda zip_path=None, source="sigmahq": real(
            zp if source == "sigmahq" else zip_path, source
        ),
    )
    return {"tag": tag, "ids": ids, "release": release}


async def test_import_is_idempotent_and_keeps_enable_state(bundle) -> None:  # type: ignore[no-untyped-def]
    rows, stats = library.parse_bundle()
    assert stats["skipped_status"] == 1 and stats["invalid"] == 1 and stats["imported"] == 4
    by = {r["sigma_id"]: r for r in rows}
    s, k, a, m = (by[bundle["ids"][x]] for x in ("sysmon", "keyword", "auditd", "macos"))
    assert s["support"]["wazuh"] == {"ok": True, "needs": "windows_sysmon", "reason": None}
    assert (
        "data.win.eventdata.image" in s["compiled"]["wazuh"]
        and "process." in s["compiled"]["elastic"]
    )
    assert k["support"]["wazuh"]["needs"] == "any" and k["support"]["elastic"]["ok"]
    assert a["support"]["wazuh"]["ok"] and not a["support"]["elastic"]["ok"]
    assert (
        not m["support"]["wazuh"]["ok"]
        and "macos/process_creation" in m["support"]["wazuh"]["reason"]
    )
    assert k["author"] == "John Doe, Foo Bar"

    async with get_sessionmaker()() as db:
        r1 = await library.import_bundle(db)
        assert r1["imported"] == 4 and not r1["skipped"]
        assert (await library.import_bundle(db))["skipped"] is True
        await db.execute(
            update(SigmaLibraryRule)
            .where(SigmaLibraryRule.sigma_id == bundle["ids"]["keyword"])
            .values(enabled=True)
        )
        await db.commit()
        await library.import_bundle(db, force=True)
        kw = await db.scalar(
            select(SigmaLibraryRule).where(SigmaLibraryRule.sigma_id == bundle["ids"]["keyword"])
        )
        assert kw is not None and kw.enabled is True  # enable state survives a re-import


def wazuh_mock(state: dict[str, Any]) -> httpx.MockTransport:
    def h(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path.endswith("/_count"):
            body = json.loads(req.content)
            q = body["query"]["bool"]["filter"][0]
            if path.startswith("/wazuh-archives"):
                return httpx.Response(200, json={"count": 0})
            if "exists" in q and q["exists"]["field"] == "data.audit.type":
                return httpx.Response(200, json={"count": 0})
            return httpx.Response(200, json={"count": 7})
        if path == "/_msearch":
            state.setdefault("params", []).append(dict(req.url.params))
            if state.get("fail_msearch"):
                raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
            lines = [json.loads(x) for x in req.content.decode().splitlines() if x.strip()]
            state["msearch"].append(lines)
            responses = []
            for body in lines[1::2]:
                qs = body["query"]["bool"]["must"][0]["query_string"]
                assert qs["allow_leading_wildcard"] is True
                q = qs["query"]
                if state.get("error_rule") and state["error_rule"] in q:
                    responses.append(
                        {"error": {"root_cause": [{"reason": "too_many_clauses"}], "reason": "x"}}
                    )
                    continue
                if "pkexec" in q:
                    n = state.get("keyword_hits", 1)
                    hits = [
                        {
                            "_index": "wazuh-alerts-4.x-2026.11.19",
                            "_id": f"kw{i}",
                            "_source": {
                                "timestamp": "2026-11-19T01:00:00.000+0000",
                                "full_log": "pkexec run",
                                "agent": {"name": "soc"},
                                "rule": {"level": 3, "description": "x", "id": "5402"},
                            },
                        }
                        for i in range(n)
                    ]
                elif "whoami" in q:
                    hits = [
                        {
                            "_index": "wazuh-alerts-4.x-2026.11.19",
                            "_id": state["existing_id"],
                            "_source": {
                                "timestamp": "2026-11-19T01:00:00.000+0000",
                                "agent": {"name": "win1"},
                                "rule": {"level": 5, "description": "y"},
                            },
                        }
                    ]
                else:
                    hits = []
                responses.append({"hits": {"hits": hits}})
            return httpx.Response(200, json={"responses": responses})
        return httpx.Response(404, json={})

    return httpx.MockTransport(h)


async def test_library_api_runner_and_coverage(app, bundle, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    state: dict[str, Any] = {"msearch": [], "existing_id": f"ex-{bundle['tag']}"}
    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200",
            username="u",
            password="p",
            transport=wazuh_mock(state),
        ),
    )
    async with get_sessionmaker()() as db:
        await library.import_bundle(db, force=True)
        # other tests' connectors must not be queried by this runner test
        others = (
            await db.scalars(
                select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
            )
        ).all()
        for o in others:
            o.enabled = False
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST lib {bundle['tag']}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result, c.enabled = {"ok": True}, True
        existing = Alert(
            id=uuid.uuid4(),
            connector_id=c.id,
            source_vendor="wazuh",
            source_product="wazuh-indexer",
            source_event_id=f"wazuh-alerts-4.x-2026.11.19/{state['existing_id']}",
            source_ref=f"wazuh-alerts-4.x-2026.11.19/{state['existing_id']}",
            event_time=datetime.now(UTC),
            severity="medium",
            source_severity="level 5",
            title="Existing Wazuh alert",
            category="other",
            raw={},
            status="new",
        )
        db.add(existing)
        await db.commit()
        cid = c.id
    lib_ids = {}
    async with get_sessionmaker()() as db:
        for k in ("sysmon", "keyword", "auditd", "macos"):
            lib_ids[k] = str(
                await db.scalar(
                    select(SigmaLibraryRule.id).where(SigmaLibraryRule.sigma_id == bundle["ids"][k])
                )
            )

    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as eng,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as l2,
    ):
        await login(eng, await make_user("security_engineer"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(l2, await make_user("soc_analyst_l2"))
        assert (await l1.get("/api/v1/detection/library")).status_code == 403
        assert (await eng.post(f"/api/v1/detection/siems/{cid}/refresh")).json()["needs"] == {
            "windows": 7,
            "windows_sysmon": 7,
            "linux_auditd": 0,
            "web": 7,
            "cloudtrail": 7,
            "any": 7,
            "auth": 7,
        }
        meta = (await l2.get("/api/v1/detection/library/meta")).json()
        assert meta["release"] == bundle["release"] and meta["total"] >= 4
        assert any(
            s["id"] == str(cid) and s["index"].startswith("wazuh-alerts") and s["archives"] is False
            for s in meta["siems"]
        )

        lst = (
            await l2.get("/api/v1/detection/library", params={"q": bundle["tag"], "page_size": 50})
        ).json()
        rows = {r["id"]: r for r in lst["items"]}
        assert rows[lib_ids["macos"]]["for_my_siem"]["runnable"] is False
        assert rows[lib_ids["auditd"]]["for_my_siem"] == {
            "runnable": True,
            "data_available": False,
            "need": "linux_auditd",
            "reason": None,
        }
        assert rows[lib_ids["keyword"]]["for_my_siem"]["data_available"] is True
        assert rows[lib_ids["keyword"]]["author"] == "John Doe, Foo Bar"
        only_data = (
            await l2.get("/api/v1/detection/library", params={"q": bundle["tag"], "data": "true"})
        ).json()
        assert {r["id"] for r in only_data["items"]} == {lib_ids["sysmon"], lib_ids["keyword"]}

        r = await eng.post(
            f"/api/v1/detection/library/{lib_ids['macos']}/enabled", json={"enabled": True}
        )
        assert r.status_code == 409 and "cannot run" in r.text
        assert (
            await l2.post(
                f"/api/v1/detection/library/{lib_ids['keyword']}/enabled", json={"enabled": True}
            )
        ).status_code == 403

        flt = {"q": bundle["tag"], "set_enabled": True}
        prev = (
            await eng.post("/api/v1/detection/library/bulk/preview", json={**flt, "expected": 0})
        ).json()
        assert prev["matches"] == 3  # sysmon, keyword, auditd (macos is not runnable)
        bad = await eng.post("/api/v1/detection/library/bulk", json={**flt, "expected": 2})
        assert bad.status_code == 409
        ok = (await eng.post("/api/v1/detection/library/bulk", json={**flt, "expected": 3})).json()
        assert ok["changed"] == 3

        # --- one detection cycle against the mock Wazuh
        out = await runner.run_cycle()
        assert out[f"TEST lib {bundle['tag']}"]["no_data"] == 1  # auditd rule: no data, not queried
        async with get_sessionmaker()() as db:
            hits = (
                await db.scalars(select(DetectionHit).where(DetectionHit.connector_id == cid))
            ).all()
            by_title = {h.rule_title: h for h in hits}
            sysh = by_title[f"Suspicious Whoami Priv {bundle['tag']}"]
            assert (
                sysh.alert_id == existing.id and sysh.created_alert is False
            )  # linked, not duplicated
            kwh = by_title[f"PwnKit Keyword {bundle['tag']}"]
            assert kwh.created_alert is True and kwh.rule_author == "John Doe, Foo Bar"
            new_alert = await db.get(Alert, kwh.alert_id)
            assert (
                new_alert.title == f"Sigma: PwnKit Keyword {bundle['tag']}"
                and new_alert.severity == "critical"
            )
            assert new_alert.raw["_vexora_sigma"]["author"] == "John Doe, Foo Bar"
            assert new_alert.raw["_vexora_sigma"]["license"] == "DRL-1.1"
            assert "T1068" in new_alert.mitre_techniques
            run = await db.get(DetectionRun, ("library", uuid.UUID(lib_ids["auditd"]), cid))
            assert run.last_status == "no_data"
        sent = [b for batch in state["msearch"] for b in batch[1::2]]
        assert len(sent) == 2 and all("range" in b["query"]["bool"]["filter"][0] for b in sent)
        # safeguards: sequential execution, small batches, keyword rules only on the raw log
        assert all(p.get("max_concurrent_searches") == "1" for p in state["params"])
        assert all(len(batch) // 2 <= runner.BATCH for batch in state["msearch"])
        by_q = {
            b["query"]["bool"]["must"][0]["query_string"]["query"]: b["query"]["bool"]["must"][0][
                "query_string"
            ]
            for b in sent
        }
        kwq = next(v for k, v in by_q.items() if "pkexec" in k)
        assert kwq["query"] == '"pkexec"' and kwq["default_field"] == "full_log"
        assert "default_field" not in next(v for k, v in by_q.items() if "whoami" in k)

        ctx = (await l2.get(f"/api/v1/alerts/{kwh.alert_id}/context")).json()
        assert ctx["detections"][0]["author"] == "John Doe, Foo Bar" and ctx["detections"][0][
            "url"
        ].startswith("https://github.com/SigmaHQ")

        # second cycle: same events are not duplicated; a noisy rule is capped and flagged
        state["keyword_hits"] = 60
        await runner.run_cycle()
        async with get_sessionmaker()() as db:
            n_kw = await db.scalar(
                select(func.count())
                .select_from(DetectionHit)
                .where(
                    DetectionHit.rule_id == uuid.UUID(lib_ids["keyword"]),
                    DetectionHit.connector_id == cid,
                )
            )
            assert n_kw == 50  # kw0 already recorded; 49 new of the first 50 processed
            run = await db.get(DetectionRun, ("library", uuid.UUID(lib_ids["keyword"]), cid))
            assert run.last_status == "noisy" and "more than 50" in run.last_error
            n_sys = await db.scalar(
                select(func.count())
                .select_from(DetectionHit)
                .where(DetectionHit.rule_id == uuid.UUID(lib_ids["sysmon"]))
            )
            assert n_sys == 1

        detail = (await l2.get(f"/api/v1/detection/library/{lib_ids['keyword']}")).json()
        assert detail["run"]["last_status"] == "noisy" and detail["license"].startswith(
            "Detection Rule License"
        )
        assert detail["url"] == "https://github.com/SigmaHQ/sigma/blob/abc123/rules/keyword.yml"

        cov = (await l2.get("/api/v1/detection/coverage", params={"scope": "all"})).json()
        if not cov["threat_informed"]:
            row = next(x for x in cov["techniques"] if x["technique"] == "T1068")
            assert row["approved_rules"] >= 1 and row["status"] == "rule"

        clone = await eng.post(f"/api/v1/detection/library/{lib_ids['keyword']}/clone")
        assert clone.status_code == 201
        rule = (await eng.get(f"/api/v1/detection/rules/{clone.json()['id']}")).json()
        assert rule["status"] == "draft" and rule["origin"] == "sigmahq" and rule["valid"]
        assert (
            "John Doe, Foo Bar" in rule["content"] and bundle["ids"]["keyword"] in rule["content"]
        )
        assert (
            await eng.post(f"/api/v1/detection/rules/{rule['id']}/enabled", json={"enabled": True})
        ).status_code == 422

        off = (
            await eng.post(
                f"/api/v1/detection/library/{lib_ids['keyword']}/enabled", json={"enabled": False}
            )
        ).json()
        assert off["enabled"] is False
    async with get_sessionmaker()() as db:
        for o in others:
            await db.execute(update(Connector).where(Connector.id == o.id).values(enabled=True))
        await db.delete(await db.get(Connector, cid))
        await db.commit()


def test_bundled_release_matches_manifest() -> None:
    m = json.loads((library.BUNDLE_DIR / "manifest.json").read_text())
    import hashlib

    data = (library.BUNDLE_DIR / m["file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == m["sha256"]
    assert (
        (library.BUNDLE_DIR / m["license_file"])
        .read_text()
        .startswith("# Detection Rule License (DRL) 1.1")
    )
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert len([n for n in z.namelist() if n.endswith(".yml")]) > 3000


async def test_detection_lock_is_released_between_cycles() -> None:
    """Regression: the advisory lock must not stay held by a pooled connection."""
    from sqlalchemy import text

    from vexora.db.session import get_engine

    for _ in range(3):
        assert "skipped" not in await runner.run_cycle()
    async with get_engine().connect() as other:
        assert (
            await other.scalar(text("select pg_try_advisory_lock(:k)"), {"k": runner.LOCK_KEY})
            is True
        )
        await other.execute(text("select pg_advisory_unlock(:k)"), {"k": runner.LOCK_KEY})


async def test_runner_stops_on_lost_connection_and_auto_disables_failing_rules(
    app, bundle, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    from vexora.integrations.connectors.wazuh import WazuhIndexerConnector

    state: dict[str, Any] = {"msearch": [], "existing_id": "none"}
    monkeypatch.setattr(
        integrations,
        "build_adapter",
        lambda c, **kw: WazuhIndexerConnector(
            url="https://idx.test.invalid:9200",
            username="u",
            password="p",
            transport=wazuh_mock(state),
        ),
    )
    monkeypatch.setattr(runner, "BATCH", 1)
    async with get_sessionmaker()() as db:
        await library.import_bundle(db, force=True)
        others = (
            await db.scalars(
                select(Connector).where(Connector.kind == "siem", Connector.enabled.is_(True))
            )
        ).all()
        for o in others:
            o.enabled = False
        c = await integrations.create(
            db,
            SYSTEM,
            name=f"TEST guard {bundle['tag']}",
            config=vendors.WazuhConfig(url="https://idx.test.invalid:9200"),
            credentials=vendors.UserPassword(username="u", password="p"),
            sync_interval_seconds=60,
        )
        c.last_test_result, c.enabled = {"ok": True}, True
        await db.execute(update(SigmaLibraryRule).values(enabled=False))
        await db.execute(
            update(SigmaLibraryRule)
            .where(
                SigmaLibraryRule.sigma_id.in_([bundle["ids"]["sysmon"], bundle["ids"]["keyword"]])
            )
            .values(enabled=True)
        )
        await db.commit()
        cid = c.id
    name = f"TEST guard {bundle['tag']}"

    # 1. The SIEM drops the connection: the cycle stops after the first batch.
    state["fail_msearch"] = True
    out = await runner.run_cycle()
    assert "connection lost" in out[name]["aborted"]
    assert len(state["params"]) == 1  # second batch never sent

    # 2. A rule that errors three runs in a row is disabled automatically.
    state["fail_msearch"] = False
    state["error_rule"] = "whoami"
    for _ in range(3):
        await runner.run_cycle()
    async with get_sessionmaker()() as db:
        sysmon = await db.scalar(
            select(SigmaLibraryRule).where(SigmaLibraryRule.sigma_id == bundle["ids"]["sysmon"])
        )
        assert sysmon.enabled is False
        st = await db.get(DetectionRun, ("library", sysmon.id, cid))
        assert st.last_status == "disabled" and "too_many_clauses" in st.last_error
        kw = await db.scalar(
            select(SigmaLibraryRule).where(SigmaLibraryRule.sigma_id == bundle["ids"]["keyword"])
        )
        assert kw.enabled is True  # healthy rules keep running
        for o in others:
            await db.execute(update(Connector).where(Connector.id == o.id).values(enabled=True))
        await db.execute(update(SigmaLibraryRule).values(enabled=False))
        await db.delete(await db.get(Connector, cid))
        await db.commit()


def test_keyword_rules_become_phrases_on_the_raw_log() -> None:
    from vexora.threat_intelligence.detection import sigma

    q = r"*exit\ signal\ Segmentation\ Fault* OR *pkexec*"
    assert sigma.keyword_phrases(q) == '"exit signal Segmentation Fault" OR "pkexec"'
    assert sigma.keyword_phrases(r"data.win.eventdata.image:*\\whoami.exe").startswith(
        "data.win.eventdata.image:*"
    )


def test_agentic_bundle_matches_manifest_and_parses() -> None:
    m = library.manifest("agentic")
    assert m["license"] == "MIT License" and m["key"] == "agentic"
    rows, stats = library.parse_bundle(source="agentic")  # checks the pinned SHA-256
    # not pinned to one release: the pack is refreshed with release/update_agentic_rules.py
    assert stats["imported"] >= 340
    assert stats["files"] - stats["imported"] <= 10  # only Sigma correlation rules fail
    assert all(r["source"] == "agentic" for r in rows)
    r = next(x for x in rows if x["path"].startswith("frameworks/artex/"))
    assert library.rule_url(r["path"], "agentic").startswith(
        "https://github.com/ThreatDefence/agentic-attack-detections/blob/" + m["commit"]
    )
    assert any(x["support"]["wazuh"]["ok"] for x in rows)
    assert {s["key"] for s in library.sources()} == {"sigmahq", "agentic"}


async def test_sources_import_side_by_side(bundle, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    rows, _ = library.parse_bundle(source="agentic")
    ag = rows[:3]
    # one agentic rule reuses an id that the SigmaHQ source already owns
    clash = {**rows[3], "sigma_id": bundle["ids"]["keyword"]}
    real = library.parse_bundle

    def fake(zip_path=None, source="sigmahq"):  # type: ignore[no-untyped-def]
        if source == "agentic":
            return [*ag, clash], {
                "files": 4,
                "skipped_status": 0,
                "invalid": 0,
                "duplicate_id": 0,
                "imported": 4,
            }
        return real(zip_path, source)

    monkeypatch.setattr(library, "parse_bundle", fake)
    async with get_sessionmaker()() as db:
        await library.import_bundle(db, force=True)
        res = await library.import_bundle(db, force=True, source="agentic")
        assert res["imported"] == 3 and res["duplicate_id"] == 1
        kw = await db.scalar(
            select(SigmaLibraryRule).where(SigmaLibraryRule.sigma_id == bundle["ids"]["keyword"])
        )
        assert kw is not None and kw.source == "sigmahq" and not kw.removed_upstream
        got = (
            await db.scalars(
                select(SigmaLibraryRule).where(
                    SigmaLibraryRule.sigma_id.in_([r["sigma_id"] for r in ag])
                )
            )
        ).all()
        assert {g.source for g in got} == {"agentic"} and len(got) == 3
        # re-importing SigmaHQ must not mark the agentic rules as removed upstream
        await library.import_bundle(db, force=True)
        for g in got:
            await db.refresh(g)
            assert g.removed_upstream is False
