"""Retention archive: data past its period goes to the storage provider before deletion.

Conversations, alerts and audit entries are SYNTHETIC TEST FIXTURES.
"""

from __future__ import annotations

import gzip
import json
import uuid
from datetime import timedelta
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text

from tests.conftest import SYSTEM, login, make_user
from tests.test_storage import FakeS3, bucket  # noqa: F401  (fixture)
from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage
from vexora.core import archive, retention
from vexora.core.archive import RetentionArchive
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.connectors.models import Connector
from vexora.integrations.storage.models import StoredObject


async def _conversation(days_old: int, title: str) -> uuid.UUID:
    u = await make_user("soc_analyst_l2")
    when = utcnow() - timedelta(days=days_old)
    cid = uuid.uuid4()
    async with get_sessionmaker()() as db:
        db.add(
            CopilotConversation(id=cid, user_id=u.id, title=title, created_at=when, updated_at=when)
        )
        await db.flush()
        db.add_all(
            [
                CopilotMessage(
                    conversation_id=cid, role="user", content=f"{title} question", created_at=when
                ),
                CopilotMessage(
                    conversation_id=cid,
                    role="assistant",
                    content=f"{title} answer",
                    created_at=when + timedelta(seconds=5),
                ),
            ]
        )
        await db.commit()
    return cid


async def _settings(c: AsyncClient, **retention_: Any) -> None:
    r = await c.patch("/api/v1/settings", json={"retention": retention_})
    assert r.status_code == 200, r.text


async def test_archive_mode_without_provider_deletes_nothing(app) -> None:  # type: ignore[no-untyped-def]
    async with get_sessionmaker()() as db:
        await db.execute(
            delete(Connector).where(
                Connector.kind == "storage",
                ~Connector.id.in_(
                    select(StoredObject.connector_id).where(StoredObject.connector_id.is_not(None))
                ),
            )
        )
        await db.commit()
        assert await archive.provider(db) is None
    old = await _conversation(60, "TEST no-provider")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        await _settings(adm, copilot_days=30, archive_to_storage=True)
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert "no storage provider" in out["skipped"]
            async with get_sessionmaker()() as db:
                assert await db.get(CopilotConversation, old) is not None  # kept
        finally:
            await _settings(adm, copilot_days=0, archive_to_storage=False)
            async with get_sessionmaker()() as db:
                await db.execute(delete(CopilotConversation).where(CopilotConversation.id == old))
                await db.commit()


async def test_archive_then_delete_and_download(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    c, fake = bucket
    old = await _conversation(60, "TEST archived")
    new = await _conversation(1, "TEST recent")
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
        AsyncClient(transport=t, base_url="http://testserver") as sup,
    ):
        await login(adm, await make_user("administrator"))
        await login(aud, await make_user("auditor"))
        await _settings(adm, copilot_days=30, archive_to_storage=True)
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert out["copilot_conversations"] >= 1 and out["archived_to"] == c.name
            async with get_sessionmaker()() as db:
                assert await db.get(CopilotConversation, old) is None
                assert await db.get(CopilotConversation, new) is not None
                left = await db.scalar(
                    select(CopilotMessage.id).where(CopilotMessage.conversation_id == old)
                )
                assert left is None  # messages removed with the conversation
            # The bucket holds ciphertext only.
            blobs = [b for k, b in fake.objects.items() if "/archive/" in f"/{k}"]
            assert blobs and all(b"TEST archived" not in b for b in blobs)

            listed = (await adm.get("/api/v1/settings/retention/archives")).json()
            assert listed["provider"]["name"] == c.name
            item = next(i for i in listed["items"] if i["dataset"] == "copilot_conversations")
            r = await aud.get(f"/api/v1/settings/retention/archives/{item['id']}/download")
            assert r.status_code == 403  # settings.manage only
            # Copilot conversations are owner-private: an Administrator cannot read the copy.
            assert item["can_download"] is False
            r = await adm.get(f"/api/v1/settings/retention/archives/{item['id']}/download")
            assert r.status_code == 403
            assert r.json()["error"]["code"] == "archive_dataset_denied"
            await login(sup, await make_user("super_admin"))
            r = await sup.get(f"/api/v1/settings/retention/archives/{item['id']}/download")
            assert r.status_code == 200
            assert r.headers["content-disposition"].endswith('.jsonl.gz"')
            lines = gzip.decompress(r.content).decode().splitlines()
            head, rows = json.loads(lines[0]), [json.loads(x) for x in lines[1:]]
            assert head["vexora_archive"] == 1 and head["dataset"] == "copilot_conversations"
            mine = next(x for x in rows if x["id"] == str(old))
            assert mine["title"] == "TEST archived"
            assert [m["content"] for m in mine["messages"]] == [
                "TEST archived question",
                "TEST archived answer",
            ]
        finally:
            await _settings(adm, copilot_days=0, archive_to_storage=False)
            async with get_sessionmaker()() as db:
                await db.execute(delete(CopilotConversation).where(CopilotConversation.id == new))
                await db.execute(
                    delete(RetentionArchive).where(RetentionArchive.provider == c.name)
                )
                await db.commit()


async def test_failed_upload_keeps_the_data(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    _, fake = bucket

    def broken(**_: Any) -> None:
        raise RuntimeError("bucket unavailable")

    fake.put_object = broken  # type: ignore[method-assign]
    old = await _conversation(60, "TEST upload fails")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as adm:
        await login(adm, await make_user("administrator"))
        await _settings(adm, copilot_days=30, archive_to_storage=True)
        try:
            out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
            assert "copilot_conversations" in out["errors"]
            async with get_sessionmaker()() as db:
                assert await db.get(CopilotConversation, old) is not None
        finally:
            await _settings(adm, copilot_days=0, archive_to_storage=False)
            async with get_sessionmaker()() as db:
                await db.execute(delete(CopilotConversation).where(CopilotConversation.id == old))
                await db.commit()


async def test_audit_prefix_is_archived_before_the_purge(bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    async with get_sessionmaker()() as db:
        for i in range(3):
            from vexora.core.audit import service as audit

            audit.record(db, category="configuration", action=f"test.archive_{i}", actor=SYSTEM)
        await db.commit()
    async with get_sessionmaker()() as db:
        top = await db.scalar(text("SELECT max(seq) FROM audit_logs"))
        older = await db.scalar(text("SELECT count(*) FROM audit_logs WHERE seq < :s"), {"s": top})
        await db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        await db.execute(
            text("UPDATE audit_logs SET occurred_at = now() - interval '400 days' WHERE seq <= :s"),
            {"s": top - 1},
        )
        await db.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete"))
        commit = db.commit
        db.commit = db.flush  # type: ignore[method-assign]  # one transaction, rolled back
        try:
            res = await retention._audit_archived(db, 365, SYSTEM)
            archived = (
                await db.scalars(
                    select(RetentionArchive).where(RetentionArchive.dataset == "audit_logs")
                )
            ).all()
            assert res["deleted"] == older and res["archives"] == len(archived) >= 1
            assert sum(a.rows for a in archived) == res["deleted"]
            assert await db.scalar(text("SELECT min(seq) FROM audit_logs")) == top
        finally:
            db.commit = commit  # type: ignore[method-assign]
            await db.rollback()
