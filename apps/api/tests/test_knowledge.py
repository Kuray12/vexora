"""Knowledge base: ingest, full-text search, agent scope, PDF, and use by the live agent."""

from __future__ import annotations

import io
import json

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from tests.conftest import login, make_user
from tests.test_ai import FakeProvider, active_provider  # noqa: F401
from vexora.ai_intelligence.knowledge import service
from vexora.ai_intelligence.knowledge.models import KnowledgeDoc
from vexora.db.session import get_sessionmaker

SOP = """# Ransomware escalation (TEST-KB)

When ransomware encryption is suspected, call the CISO on duty and the backup team.

## Contacts

CISO duty phone: 0800-TEST. Backup team channel: #backup-oncall.

## Containment

Isolate affected hosts with the EDR; never power them off before memory capture.
"""


def _pdf(text: str) -> bytes:
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    y = 800
    for line in text.splitlines():
        c.drawString(40, y, line)
        y -= 16
    c.save()
    return buf.getvalue()


async def _cleanup() -> None:
    async with get_sessionmaker()() as db:
        await db.execute(delete(KnowledgeDoc).where(KnowledgeDoc.title.like("TEST-KB%")))
        await db.commit()


def test_chunks_follow_headings() -> None:
    parts = service.chunks(SOP)
    assert [h for h, _ in parts] == ["Ransomware escalation (TEST-KB)", "Contacts", "Containment"]
    long = service.chunks("# A\n\n" + ("word " * 2000))
    assert all(len(t) <= service.CHUNK for _, t in long) and len(long) > 3


async def test_api_add_search_scope_pdf_and_rbac(app) -> None:  # type: ignore[no-untyped-def]
    await _cleanup()
    t = ASGITransport(app=app)
    try:
        async with (
            AsyncClient(transport=t, base_url="http://testserver") as adm,
            AsyncClient(transport=t, base_url="http://testserver") as l1,
        ):
            await login(adm, await make_user("super_admin"))
            await login(l1, await make_user("soc_analyst_l1"))
            r = await adm.post(
                "/api/v1/knowledge",
                data={"title": "TEST-KB ransomware SOP", "text": SOP, "agents": "responder,hunter"},
            )
            assert r.status_code == 201, r.text
            assert r.json()["chunks"] == 3 and r.json()["agents"] == ["hunter", "responder"]
            dup = await adm.post("/api/v1/knowledge", data={"title": "TEST-KB again", "text": SOP})
            assert dup.status_code == 422
            pdf = await adm.post(
                "/api/v1/knowledge",
                data={"title": "TEST-KB phishing PDF"},
                files={
                    "file": (
                        "phish.pdf",
                        _pdf("Phishing triage TESTPDFWORD\nReport to SOC"),
                        "application/pdf",
                    )
                },
            )
            assert pdf.status_code == 201, pdf.text
            assert (
                await l1.post("/api/v1/knowledge", data={"title": "TEST-KB x", "text": SOP})
            ).status_code == 403
            hits = (
                await l1.get(
                    "/api/v1/knowledge/search",
                    params={"q": "who to call for ransomware", "agent": "responder"},
                )
            ).json()
            assert hits and hits[0]["document"] == "TEST-KB ransomware SOP"
            none = (
                await l1.get(
                    "/api/v1/knowledge/search",
                    params={"q": "ransomware contacts", "agent": "triage"},
                )
            ).json()
            assert all(h["document"] != "TEST-KB ransomware SOP" for h in none)  # scoped
            assert (await l1.get("/api/v1/knowledge/search", params={"q": "TESTPDFWORD"})).json()[
                0
            ]["document"] == "TEST-KB phishing PDF"
            # Agent Hub: per-agent lists and counts (own + shared)
            mine = (await adm.get("/api/v1/knowledge", params={"agent": "responder"})).json()
            titles = {d["title"] for d in mine}
            assert "TEST-KB ransomware SOP" in titles and "TEST-KB phishing PDF" in titles
            tri = (await adm.get("/api/v1/knowledge", params={"agent": "triage"})).json()
            assert "TEST-KB ransomware SOP" not in {d["title"] for d in tri}
            hub = {a["key"]: a for a in (await adm.get("/api/v1/copilot/agents")).json()["agents"]}
            assert hub["responder"]["knowledge"] >= 1 and hub["hunter"]["knowledge"] >= 1
            assert hub["triage"]["shared_knowledge"] >= 1  # the PDF is shared with all
            did = r.json()["id"]
            off = await adm.patch(f"/api/v1/knowledge/{did}", json={"enabled": False})
            assert off.json()["enabled"] is False
            gone = (
                await l1.get(
                    "/api/v1/knowledge/search", params={"q": "ransomware", "agent": "responder"}
                )
            ).json()
            assert all(h["document"] != "TEST-KB ransomware SOP" for h in gone)
    finally:
        await _cleanup()


async def test_agent_reads_knowledge_first(app, active_provider) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    await _cleanup()
    async with get_sessionmaker()() as db:
        await service.add(
            db,
            title="TEST-KB ransomware SOP",
            body=SOP,
            source="paste",
            filename=None,
            agents=["responder"],
            tags=[],
            user_id=None,
        )
        await db.commit()
    r1 = {"thought": "Enough.", "tool_calls": [], "enough_evidence": True, "escalate": False}
    ans = {
        "answer": "Call the CISO on duty [E1].",
        "evidence_ids": ["E1"],
        "confidence": "high",
        "limitations": [],
        "follow_up_questions": [],
    }
    active_provider["fake"] = FakeProvider([r1, ans])
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
            await login(c, await make_user("soc_analyst_l2"))
            res = await c.post(
                "/api/v1/copilot/agent/stream",
                json={
                    "question": "Ransomware suspected: who do we escalate to?",
                    "mode": "respond",
                },
            )
            ev = [json.loads(x[6:]) for x in res.text.splitlines() if x.startswith("data: ")]
            first = next(e for e in ev if e["type"] == "step" and e["status"] == "done")
            assert first["tool"] == "kb.search" and first["round"] == 0
            assert "CISO" in json.dumps(first["result"])
            prompt = active_provider["fake"].calls[0]["messages"][0]["content"]
            assert "kb.search" in prompt
            assert ev[-2]["message"]["data"]["evidence_ids"] == ["E1"]
    finally:
        await _cleanup()
