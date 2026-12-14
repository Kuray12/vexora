"""OpenCTI adversary context: parsing, staged sync, attribution, actor API (mock source only)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import login, make_user
from tests.test_ai import make_run_with_alerts
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors import service as integrations
from vexora.integrations.connectors.models import Connector
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.correlation import service as correlation
from vexora.threat_intelligence.threat_intel import opencti_intel as oi
from vexora.threat_intelligence.threat_intel import service as ti
from vexora.threat_intelligence.threat_intel.adapters import IndicatorIn
from vexora.threat_intelligence.threat_intel.models import (
    ActorRelation,
    AttackTechnique,
    IndicatorActor,
    ThreatActor,
)


def test_parsing_handles_opencti_placeholders() -> None:
    assert oi.real_date("1970-01-01T00:00:00.000Z") is None
    assert oi.real_date("5138-11-16T09:46:40.000Z") is None
    assert oi.real_date("2019-09-01T04:00:00.000Z").year == 2019  # type: ignore[union-attr]
    assert (
        oi.clean_description(
            "[Lazarus](https://attack.mitre.org/groups/G0032) did X.(Citation: Y 2020)"
        )
        == "Lazarus did X."
    )
    a = oi.parse_actor(
        {
            "standard_id": "intrusion-set--1",
            "name": "APT T",
            "aliases": ["A1", None],
            "first_seen": "1970-01-01T00:00:00.000Z",
            "objectMarking": [{"definition": "TLP:AMBER"}],
            "primary_motivation": "espionage",
            "goals": [],
            "externalReferences": {
                "edges": [{"node": {"source_name": "mitre-attack", "external_id": "G9"}}]
            },
        },
        "intrusion_set",
    )
    assert a is not None and a["aliases"] == ["A1"] and a["first_seen"] is None
    assert a["tlp"] == "tlp:amber" and a["attrs"] == {"primary_motivation": "espionage"}
    assert a["external_refs"][0]["id"] == "G9"
    assert (
        oi.parse_technique({"name": "Forced Integer Overflow", "x_mitre_id": None}) is None
    )  # CAPEC
    assert oi.parse_technique(
        {
            "name": "PowerShell",
            "x_mitre_id": "t1059.001",
            "killChainPhases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                {"kill_chain_name": "lockheed", "phase_name": "exploitation"},
            ],
        }
    ) == {"technique_id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]}


class FakeOpenCTI:
    """Indicators via fetch(); adversary context via _gql(), two pages per stage."""

    def __init__(self, tag: str, ip: str) -> None:
        self.tag, self.ip = tag, ip
        self.gql_calls: list[tuple[str, Any]] = []

    def ref(self, kind: str, n: int = 1) -> str:
        return f"{kind}--{self.tag}-{n}"

    async def fetch(self, since: datetime, token: Any) -> tuple[list[IndicatorIn], Any]:
        return [
            IndicatorIn("ip", self.ip, self.ip, threat="C2", source_ref=self.ref("indicator"))
        ], None

    async def _gql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        field = query.split("{", 2)[1].split("(")[0].strip()
        after = variables.get("after")
        self.gql_calls.append((field, after))
        nodes: list[dict[str, Any]] = []
        if field == "attackPatterns":
            nodes = [
                {
                    "name": "PowerShell",
                    "x_mitre_id": "T1059.001",
                    "killChainPhases": [
                        {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                    ],
                },
                {"name": "CAPEC thing", "x_mitre_id": None},
            ]
        elif field == "intrusionSets":
            nodes = [
                {
                    "standard_id": self.ref("intrusion-set"),
                    "name": f"APT {self.tag}",
                    "aliases": ["Kitten"],
                    "description": "Espionage (Citation: X)",
                    "confidence": 80,
                    "first_seen": "1970-01-01T00:00:00.000Z",
                    "last_seen": "2026-01-02T00:00:00.000Z",
                }
            ]
        elif field == "stixCoreRelationships" and '"uses"' in query:
            nodes = [
                {
                    "standard_id": self.ref("relationship"),
                    "from": {
                        "entity_type": "Intrusion-Set",
                        "standard_id": self.ref("intrusion-set"),
                    },
                    "to": {
                        "standard_id": "attack-pattern--x",
                        "name": "T1059.001",
                        "x_mitre_id": "T1059.001",
                    },
                }
            ]
        elif field == "stixCoreRelationships" and '"targets"' in query:
            nodes = [
                {
                    "standard_id": self.ref("relationship", 2),
                    "from": {
                        "entity_type": "Intrusion-Set",
                        "standard_id": self.ref("intrusion-set"),
                    },
                    "to": {"entity_type": "Sector", "name": f"Finance-{self.tag}"},
                }
            ]
        elif field == "stixCoreRelationships" and '"indicates"' in query:
            nodes = [
                {
                    "standard_id": self.ref("relationship", 3),
                    "from": {"entity_type": "Indicator", "standard_id": self.ref("indicator")},
                    "to": {"standard_id": self.ref("intrusion-set")},
                }
            ]
        # two pages: the first page carries the data, the second is empty
        if after:
            nodes = []
        return {
            field: {
                "edges": [{"node": n} for n in nodes],
                "pageInfo": {"endCursor": "p2" if not after else None, "hasNextPage": not after},
            }
        }

    async def aclose(self) -> None:
        pass


async def test_staged_sync_attribution_and_actor_api(app, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    tag = uuid.uuid4().hex[:8]
    ip = f"198.51.100.{int(tag[:2], 16) % 250 + 1}"
    monkeypatch.setattr(ti, "INTEL_PAGES", 5)  # forces a resume across runs
    _, ids = await make_run_with_alerts(n_related=0)
    async with get_sessionmaker()() as db:
        a = await db.get(Alert, ids[0])
        a.entities = [*a.entities, {"type": "ip", "value": ip}]
        await db.commit()
        await correlation.link_alerts(db, ids)
        await db.commit()
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as l1,
        AsyncClient(transport=t, base_url="http://testserver") as eng,
    ):
        await login(adm, await make_user("administrator"))
        await login(l1, await make_user("soc_analyst_l1"))
        await login(eng, await make_user("security_engineer"))
        r = await adm.post(
            "/api/v1/integrations/connectors",
            json={
                "name": f"TEST OpenCTI {tag}",
                "vendor": "opencti",
                "product": "opencti",
                "config": {"url": "http://10.0.0.5:8080"},
                "credentials": {"api_token": "t" * 20},
                "sync_interval_seconds": 3600,
            },
        )
        assert r.status_code == 201, r.text
        cid = uuid.UUID(r.json()["id"])
        fake = FakeOpenCTI(tag, ip)
        async with get_sessionmaker()() as db:
            j1 = await integrations.sync(db, await db.get(Connector, cid), adapter=fake)
            assert j1.status == "succeeded", j1.error
            c = await db.get(Connector, cid)
            assert any(st.get("resume") for st in c.cursor["intel"].values())  # budget exhausted
            assert (c.next_sync_at - c.last_sync_at).total_seconds() < 120
            for _ in range(5):
                j = await integrations.sync(db, await db.get(Connector, cid), adapter=fake)
                assert j.status == "succeeded", j.error
                await db.refresh(c)
                if not any(st.get("resume") for st in c.cursor["intel"].values()):
                    break
            assert all("since" in c.cursor["intel"].get(s, {}) for s in oi.STAGES), c.cursor
            actor = (
                await db.scalars(select(ThreatActor).where(ThreatActor.connector_id == cid))
            ).one()
            assert (
                actor.name == f"APT {tag}"
                and actor.first_seen is None
                and actor.description == "Espionage"
            )
            assert (await db.get(AttackTechnique, "T1059.001")).name == "PowerShell"  # type: ignore[union-attr]
            rels = (
                await db.scalars(select(ActorRelation).where(ActorRelation.connector_id == cid))
            ).all()
            assert {(x.target_kind, x.value) for x in rels} == {
                ("technique", "T1059.001"),
                ("sector", f"Finance-{tag}"),
            }
            assert (
                await db.scalars(select(IndicatorActor).where(IndicatorActor.connector_id == cid))
            ).one()
            # a second full run is incremental and idempotent
            before = len(fake.gql_calls)
            await integrations.sync(db, await db.get(Connector, cid), adapter=fake)
            assert len(fake.gql_calls) > before
            assert (
                len(
                    (
                        await db.scalars(select(ThreatActor).where(ThreatActor.connector_id == cid))
                    ).all()
                )
                == 1
            )

        lst = (
            await l1.get("/api/v1/threat-intel/actors", params={"sighted": "true", "q": tag})
        ).json()
        row = next(x for x in lst["items"] if x["name"] == f"APT {tag}")
        assert row["sighted_entities"] == 1 and row["techniques"] == 1 and row["indicators"] == 1
        assert row["targets"] == {"sector": [f"Finance-{tag}"]}
        assert (
            await l1.get(
                "/api/v1/threat-intel/actors", params={"q": "kitten", "kind": "intrusion_set"}
            )
        ).json()["total"] >= 1
        by_target = (
            await l1.get("/api/v1/threat-intel/actors", params={"target": f"Finance-{tag}"})
        ).json()
        assert [x["name"] for x in by_target["items"]] == [f"APT {tag}"]
        d = (await l1.get(f"/api/v1/threat-intel/actors/{row['id']}")).json()
        assert d["techniques"][0] == {
            "id": "T1059.001",
            "name": "PowerShell",
            "tactics": ["execution"],
            "observed_in_alerts": d["techniques"][0]["observed_in_alerts"],
        }
        assert d["sightings"][0]["entity"]["value"] == ip
        facets = (await l1.get("/api/v1/threat-intel/actors/facets")).json()
        assert facets["by_kind"]["intrusion_set"] >= 1 and facets["sighted"] >= 1

        ctx = (await l1.get(f"/api/v1/alerts/{ids[0]}/context")).json()
        m = next(x for x in ctx["threat_intel"] if x["indicator"]["value"] == ip)
        assert m["attributed_to"] == [
            {"id": row["id"], "name": f"APT {tag}", "kind": "intrusion_set"}
        ]

        # Detection coverage scoped to the sector the actor targets: T1059.001 is a gap.
        cov = (
            await eng.get(
                "/api/v1/detection/coverage", params={"scope": "target", "target": f"Finance-{tag}"}
            )
        ).json()
        assert cov["threat_informed"] and cov["summary"]["actors_in_scope"] == 1
        tech = next(x for x in cov["techniques"] if x["technique"] == "T1059.001")
        assert tech["actors"] == 1 and tech["name"] == "PowerShell"
        assert tech["status"] in ("gap", "observed", "rule")
        assert (
            await adm.get("/api/v1/threat-intel/actors")
        ).status_code == 403  # no SOC data access
