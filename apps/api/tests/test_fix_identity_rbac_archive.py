"""Regression tests: self-held role edits (F16), per-dataset archive access (F08) and the
retention predicate re-check at delete time (F12)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, update

from tests.conftest import SYSTEM, login, make_user
from tests.test_retention_archive import _conversation
from vexora.ai_intelligence.copilot.models import CopilotConversation, CopilotMessage
from vexora.core import archive
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES
from vexora.db.base import utcnow
from vexora.db.session import get_sessionmaker
from vexora.integrations.storage import service as storage_service

# --------------------------------------------------------------------------- F16


async def test_cannot_add_permissions_to_a_role_you_hold(app) -> None:  # type: ignore[no-untyped-def]
    t = ASGITransport(app=app)
    async with (
        AsyncClient(transport=t, base_url="http://testserver") as sup,
        AsyncClient(transport=t, base_url="http://testserver") as me,
    ):
        await login(sup, await make_user("super_admin"))
        perms = ["roles.read", "roles.manage", "dashboard.read"]
        r = await sup.post(
            "/api/v1/roles",
            json={"name": f"Role editors {uuid.uuid4().hex[:6]}", "permissions": perms},
        )
        assert r.status_code == 201, r.text
        role = r.json()
        await login(me, await make_user(role["key"]))
        url = f"/api/v1/roles/{role['id']}"
        r = await me.patch(url, json={"permissions": [*perms, "audit.read", "users.read"]})
        assert r.status_code == 403 and r.json()["error"]["code"] == "self_modification"
        assert (await me.get("/api/v1/audit/logs")).status_code == 403
        # narrowing your own role, or renaming it, is still allowed
        r = await me.patch(url, json={"permissions": ["roles.read", "roles.manage"]})
        assert r.status_code == 200, r.text
        # and someone who does not hold it can widen it
        r = await sup.patch(url, json={"permissions": [*perms, "audit.read"]})
        assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- F08


def test_archive_download_needs_the_dataset_read_permission() -> None:
    admin = frozenset({"settings.manage", "settings.read", "users.manage", "audit.read"})
    assert archive.can_download(admin, "audit_logs")
    assert not archive.can_download(admin, "closed_alerts")
    assert not archive.can_download(admin, "hunt_runs")
    assert not archive.can_download(admin, "copilot_conversations")
    assert archive.can_download(admin | {"alerts.read"}, "closed_alerts")
    assert archive.can_download(admin | {"threat_hunting.execute"}, "hunt_runs")
    full = admin | PRIVILEGED_PERMISSION_CODES
    assert archive.can_download(full, "copilot_conversations")
    assert not archive.can_download(full - {"settings.manage"}, "audit_logs")
    # unknown datasets fail closed
    assert not archive.can_download(admin | {"alerts.read"}, "unknown_dataset")
    assert archive.can_download(full, "unknown_dataset")


# --------------------------------------------------------------------------- F12


def _copilot_only(cid: uuid.UUID) -> dict[str, Any]:
    t = CopilotConversation.__table__
    cutoff = utcnow() - timedelta(days=30)
    return {
        "table": t,
        "where": (t.c.updated_at < cutoff) & t.c.id.in_([cid]),
        "order": t.c.updated_at,
        "time_key": "updated_at",
        "criteria": {"test": True},
    }


async def _fake_store(touch: uuid.UUID | None) -> Any:
    async def store(db, actor, dataset, rows, *, time_key, criteria):  # type: ignore[no-untyped-def]
        if touch is not None:  # a concurrent chat message lands during the upload
            async with get_sessionmaker()() as other:
                other.add(CopilotMessage(conversation_id=touch, role="user", content="TEST late"))
                await other.execute(
                    update(CopilotConversation)
                    .where(CopilotConversation.id == touch)
                    .values(updated_at=utcnow())
                )
                await other.commit()
        return SimpleNamespace(object_id=uuid.uuid4())

    return store


async def test_archive_delete_rechecks_the_retention_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    changed = await _conversation(60, "TEST changed during upload")
    stable = await _conversation(60, "TEST stable")
    try:
        monkeypatch.setattr(archive, "store_batch", await _fake_store(changed))
        discarded: list[Any] = []

        async def fake_discard(db: Any, connector_id: Any, key: Any) -> bool:
            discarded.append((connector_id, key))
            return True

        monkeypatch.setattr(storage_service, "discard", fake_discard)
        async with get_sessionmaker()() as db:
            with pytest.raises(archive.ArchiveChanged):
                await archive.archive_and_delete(
                    db, SYSTEM, "copilot_conversations", **_copilot_only(changed)
                )
        assert len(discarded) == 1  # the uploaded blob of the rolled-back batch is removed
        async with get_sessionmaker()() as db:
            assert await db.get(CopilotConversation, changed) is not None  # kept

        monkeypatch.setattr(archive, "store_batch", await _fake_store(None))
        async with get_sessionmaker()() as db:
            res = await archive.archive_and_delete(
                db, SYSTEM, "copilot_conversations", **_copilot_only(stable)
            )
        assert res == {"deleted": 1, "archives": 1}
        async with get_sessionmaker()() as db:
            assert await db.get(CopilotConversation, stable) is None
    finally:
        async with get_sessionmaker()() as db:
            await db.execute(
                delete(CopilotConversation).where(CopilotConversation.id.in_([changed, stable]))
            )
            await db.commit()
