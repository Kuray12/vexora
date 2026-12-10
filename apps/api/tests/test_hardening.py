"""audit hash chain, retention, secret-key rotation."""

from __future__ import annotations

import os
import secrets
import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError

from tests.conftest import SYSTEM, login, make_user
from vexora.config import get_settings
from vexora.core.audit import chain
from vexora.core.audit import service as audit
from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker


async def _entries(n: int = 3) -> None:
    async with get_sessionmaker()() as db:
        for i in range(n):
            audit.record(
                db,
                category="configuration",
                action="test.chain",
                actor=SYSTEM,
                details={"i": i, "tag": uuid.uuid4().hex},
            )
        await db.commit()


async def test_chain_is_valid_and_detects_edits_and_removals() -> None:
    await _entries()
    async with get_sessionmaker()() as db:
        ok = await chain.verify(db)
        assert ok["ok"], ok["problems"]
        assert ok["entries"] >= 3 and len(ok["head_hash"]) == 64
        last = await db.scalar(text("SELECT max(seq) FROM audit_logs"))
        # tampering is simulated by the table owner with the protective trigger disabled,
        # inside a transaction that is rolled back
        await db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        await db.execute(
            text("UPDATE audit_logs SET details = '{\"i\": 99}' WHERE seq = :s"), {"s": last - 1}
        )
        edited = await chain.verify(db)
        assert not edited["ok"] and "edited" in edited["problems"][0]
        await db.rollback()
    async with get_sessionmaker()() as db:
        last = await db.scalar(text("SELECT max(seq) FROM audit_logs"))
        await db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        await db.execute(text("DELETE FROM audit_logs WHERE seq = :s"), {"s": last - 1})
        removed = await chain.verify(db)
        assert not removed["ok"] and "removed" in " ".join(removed["problems"])
        await db.rollback()


async def test_database_refuses_updates_and_recent_deletes() -> None:
    await _entries(1)
    async with get_sessionmaker()() as db:
        last = await db.scalar(text("SELECT max(seq) FROM audit_logs"))
        with pytest.raises(DBAPIError, match="append-only"):
            await db.execute(text("UPDATE audit_logs SET action = 'x' WHERE seq = :s"), {"s": last})
        await db.rollback()
        await db.execute(text("SET LOCAL vexora.audit_purge = 'on'"))
        with pytest.raises(DBAPIError, match="append-only"):  # younger than 90 days
            await db.execute(text("DELETE FROM audit_logs WHERE seq = :s"), {"s": last})
        await db.rollback()


async def test_retention_purge_keeps_the_chain_verifiable() -> None:
    await _entries(4)
    async with get_sessionmaker()() as db:
        first = await db.scalar(text("SELECT min(seq) FROM audit_logs"))
        # age the oldest entries (owner, trigger off, rolled back at the end)
        await db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
        await db.execute(
            text("UPDATE audit_logs SET occurred_at = now() - interval '400 days' WHERE seq < :s"),
            {"s": first + 3},
        )
        await db.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete"))
        commit = db.commit
        db.commit = db.flush  # type: ignore[method-assign]  # keep everything in this transaction
        try:
            res = await chain.purge_before(db, 365, SYSTEM)
        finally:
            db.commit = commit  # type: ignore[method-assign]
        assert res["deleted"] == 3
        v = await chain.verify(db)
        assert v["starts_from"] == "retention purge anchor"
        # the aged entries' own hashes changed, but they are gone; the rest verifies
        assert not any("removed" in p or "start" in p for p in v["problems"]), v["problems"]
        await db.rollback()


async def test_api_and_retention_settings(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as adm,
        AsyncClient(transport=t, base_url="http://testserver") as aud,
    ):
        await login(adm, await make_user("administrator"))
        await login(aud, await make_user("auditor"))
        v = (await aud.get("/api/v1/audit/chain")).json()
        assert v["ok"] and v["head_hash"]
        bad = await adm.patch("/api/v1/settings", json={"retention": {"audit_days": 30}})
        assert bad.status_code == 422
        r = await adm.patch(
            "/api/v1/settings", json={"retention": {"copilot_days": 30, "hunt_run_days": 30}}
        )
        assert r.json()["retention"]["copilot_days"] == 30
        from vexora.ai_intelligence.copilot.models import CopilotConversation

        u = await make_user("soc_analyst_l2")
        async with get_sessionmaker()() as db:
            old = CopilotConversation(
                id=uuid.uuid4(),
                user_id=u.id,
                title="old",
                created_at=utcnow() - timedelta(days=60),
                updated_at=utcnow() - timedelta(days=60),
            )
            new = CopilotConversation(id=uuid.uuid4(), user_id=u.id, title="new")
            db.add_all([old, new])
            await db.commit()
        out = (await adm.post("/api/v1/settings/retention/run")).json()["deleted"]
        assert out["copilot_conversations"] >= 1
        async with get_sessionmaker()() as db:
            assert await db.get(CopilotConversation, old.id) is None
            assert await db.get(CopilotConversation, new.id) is not None
            await db.execute(delete(CopilotConversation).where(CopilotConversation.id == new.id))
            await db.commit()
        await adm.patch(
            "/api/v1/settings", json={"retention": {"copilot_days": 0, "hunt_run_days": 0}}
        )


# --------------------------------------------------------------------------- key rotation


@pytest.fixture
def rotated_key() -> Iterator[tuple[str, str]]:
    """Switch to a new secret key with the old one in the key ring; restore afterwards."""
    old = os.environ["VEXORA_SECRET_KEY"]
    new = secrets.token_urlsafe(48)

    yield old, new
    _apply(old, None)


def _apply(current: str, previous: str | None) -> None:
    os.environ["VEXORA_SECRET_KEY"] = current
    if previous:
        os.environ["VEXORA_PREVIOUS_SECRET_KEYS"] = previous
    else:
        os.environ.pop("VEXORA_PREVIOUS_SECRET_KEYS", None)
    get_settings.cache_clear()
    crypto._fernet.cache_clear()
    from vexora.integrations.storage import service as storage

    storage._ring.cache_clear()


def test_key_ring_decrypts_old_and_rotates(rotated_key) -> None:  # type: ignore[no-untyped-def]
    old, new = rotated_key
    token = crypto.encrypt("seed", purpose="t")
    _apply(new, old)
    assert crypto.decrypt(token, purpose="t") == "seed"
    assert crypto.needs_rotation(token, purpose="t")
    fresh = crypto.rotate(token, purpose="t")
    assert not crypto.needs_rotation(fresh, purpose="t")
    _apply(new, None)  # old key removed: only the rotated value still decrypts
    assert crypto.decrypt(fresh, purpose="t") == "seed"
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(token, purpose="t")
    _apply(old, None)


async def test_reencrypt_rewrites_connector_secrets_and_objects(rotated_key) -> None:  # type: ignore[no-untyped-def]
    from tests.test_storage import FakeS3
    from vexora.core.security import reencrypt
    from vexora.integrations.connectors import service as isvc
    from vexora.integrations.connectors import vendors
    from vexora.integrations.connectors.models import Connector
    from vexora.integrations.storage import service as storage
    from vexora.integrations.storage.models import StoredObject

    old, new = rotated_key
    fake = FakeS3()
    spec = vendors.get("minio", "s3")
    async with get_sessionmaker()() as db:
        await db.execute(delete(Connector).where(Connector.kind == "storage"))
        c = Connector(
            id=uuid.uuid4(),
            name=f"ROT {uuid.uuid4().hex[:4]}",
            kind="storage",
            vendor="minio",
            product="s3",
            enabled=True,
            config=spec.config_model(bucket="rot", endpoint_url="https://m.example").model_dump(),
            credentials_encrypted=isvc._encrypt_credentials(
                spec.credentials_model(access_key_id="key", secret_access_key="s3cret12")
            ),
            last_test_result={"ok": True, "checks": []},
            sync_interval_seconds=3600,
        )
        db.add(c)
        await db.commit()
        orig = isvc.build_adapter
        isvc.build_adapter = lambda conn, **kw: orig(conn, client=fake)  # type: ignore[assignment]
        try:
            obj = await storage.put(db, SYSTEM, b"evidence", purpose="evidence")
            await db.commit()
            _apply(new, old)
            dry = await reencrypt.run(db, dry_run=True)
            assert dry["secrets"]["connectors.credentials_encrypted"]["old_key"] >= 1
            assert dry["objects"]["old_key"] == 1 and not dry["errors"]
            done = await reencrypt.run(db, dry_run=False)
            assert done["objects"]["rewritten"] == 1 and not done["errors"]
            _apply(new, None)  # old key gone: everything still readable
            _, data = await storage.get(db, obj.id)
            assert data == b"evidence"
            await db.refresh(c)
            assert isvc.build_adapter(c) is not None
            again = await reencrypt.run(db, dry_run=True)
            assert again["objects"]["old_key"] == 0
        finally:
            isvc.build_adapter = orig  # type: ignore[assignment]
            _apply(old, None)
            await db.execute(delete(StoredObject).where(StoredObject.connector_id == c.id))
            await db.execute(delete(Connector).where(Connector.id == c.id))
            await db.commit()
    _ = select
