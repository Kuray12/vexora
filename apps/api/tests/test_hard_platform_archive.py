"""Hardening: retention archives expire and can be deleted (H26). Archive contents are
SYNTHETIC TEST FIXTURES; the bucket is the in-memory FakeS3 of test_storage."""

from __future__ import annotations

from datetime import timedelta

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from tests.conftest import SYSTEM, login, make_user
from tests.test_storage import bucket  # noqa: F401  (fixture)
from vexora.core import archive, retention
from vexora.core.archive import RetentionArchive
from vexora.core.audit.models import AuditLog
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.storage.models import StoredObject


async def _archive(dataset: str, title: str) -> RetentionArchive:
    async with get_sessionmaker()() as db:
        a = await archive.store_batch(
            db,
            SYSTEM,
            dataset,
            [{"id": title, "created_at": utcnow(), "title": title}],
            time_key="created_at",
            criteria={"test": True},
        )
        await db.commit()
        return a


def _keys(fake) -> set[str]:  # type: ignore[no-untyped-def]
    return {k for k in fake.objects if "archive/" in k}


async def test_delete_archive_removes_blob_and_record_and_is_audited(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    _, fake = bucket
    hunts = await _archive("hunt_runs", "TEST hunt archive")
    copilot = await _archive("copilot_conversations", "TEST private archive")
    assert len(_keys(fake)) == 2
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
        AsyncClient(transport=t, base_url="http://testserver") as sup,
    ):
        await login(adm, await make_user("administrator"))
        await login(aud, await make_user("auditor"))
        await login(sup, await make_user("super_admin"))
        url = f"/api/v1/settings/retention/archives/{hunts.id}"
        assert (await aud.delete(url)).status_code == 403  # settings.manage required
        # Copilot archives are owner-private copies: only who may read them may delete them.
        r = await adm.delete(f"/api/v1/settings/retention/archives/{copilot.id}")
        assert r.status_code == 403 and r.json()["error"]["code"] == "archive_dataset_denied"
        assert (await sup.delete(url)).status_code == 204
        assert (await sup.delete(url)).status_code == 404
        assert (
            await sup.delete(f"/api/v1/settings/retention/archives/{copilot.id}")
        ).status_code == 204
    assert _keys(fake) == set()
    async with get_sessionmaker()() as db:
        for a in (hunts, copilot):
            assert await db.get(RetentionArchive, a.id) is None
            assert await db.get(StoredObject, a.object_id) is None
        logged = (
            await db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "retention.archive_delete",
                    AuditLog.resource_id == str(hunts.id),
                )
            )
        ).all()
        assert len(logged) == 1 and logged[0].details["dataset"] == "hunt_runs"


async def test_failed_blob_delete_keeps_the_record(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    _, fake = bucket
    a = await _archive("hunt_runs", "TEST stuck archive")

    def broken(**_: object) -> None:
        raise RuntimeError("bucket unavailable")

    fake.delete_object = broken  # type: ignore[method-assign]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("super_admin"))
        r = await c.delete(f"/api/v1/settings/retention/archives/{a.id}")
        assert r.status_code == 502 and r.json()["error"]["code"] == "archive_delete_failed"
    async with get_sessionmaker()() as db:
        assert await db.get(RetentionArchive, a.id) is not None
        del fake.delete_object
        await archive.delete_archive(db, await db.get(RetentionArchive, a.id))  # type: ignore[arg-type]
        await db.commit()


async def test_archives_past_archive_days_expire_on_the_daily_run(app, bucket) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    _, fake = bucket
    old = await _archive("hunt_runs", "TEST old archive")
    new = await _archive("hunt_runs", "TEST new archive")
    async with get_sessionmaker()() as db:
        await db.execute(
            update(RetentionArchive)
            .where(RetentionArchive.id == old.id)
            .values(created_at=utcnow() - timedelta(days=40))
        )
        await db.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        await login(c, await make_user("administrator"))
        bad = await c.patch("/api/v1/settings", json={"retention": {"archive_days": 5}})
        assert bad.status_code == 422  # 0 or 30-3650
        r = await c.patch("/api/v1/settings", json={"retention": {"archive_days": 30}})
        assert r.status_code == 200 and r.json()["retention"]["archive_days"] == 30
        try:
            async with get_sessionmaker()() as db:
                out = await retention.run(db)
            assert out["archives_expired"] == {"deleted": 1, "failed": 0}
            async with get_sessionmaker()() as db:
                assert await db.get(RetentionArchive, old.id) is None
                assert await db.get(StoredObject, old.object_id) is None
                assert await db.get(RetentionArchive, new.id) is not None
                assert await db.scalar(
                    select(AuditLog.id).where(AuditLog.action == "retention.archive_expired")
                )
            assert len(_keys(fake)) == 1
        finally:
            await c.patch("/api/v1/settings", json={"retention": {"archive_days": 0}})
            async with get_sessionmaker()() as db:
                left = await db.get(RetentionArchive, new.id)
                if left is not None:
                    await archive.delete_archive(db, left)
                    await db.commit()
