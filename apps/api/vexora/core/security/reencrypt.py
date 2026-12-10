"""Re-encrypt everything stored at rest with the current ``VEXORA_SECRET_KEY``.

Rotation procedure (see docs/09-hardening.md):

1. Set ``VEXORA_PREVIOUS_SECRET_KEYS=<old key>`` and ``VEXORA_SECRET_KEY=<new key>``;
   restart. Everything still decrypts (key ring).
2. ``vexora reencrypt --dry-run`` shows what still uses an old key;
   ``vexora reencrypt`` rewrites it (idempotent, safe to repeat after an interruption).
3. When the dry run reports nothing left, remove ``VEXORA_PREVIOUS_SECRET_KEYS``.

Sessions are not encrypted with this key and stay valid.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor
from vexora.core.audit import service as audit
from vexora.core.security import crypto


async def run(db: AsyncSession, *, dry_run: bool) -> dict[str, Any]:
    from vexora.ai_intelligence.llm.models import AIProvider
    from vexora.ai_intelligence.llm.service import KEY_PURPOSE
    from vexora.core.identity.auth_service import MFA_PURPOSE
    from vexora.core.identity.models import User
    from vexora.integrations.connectors.models import Connector
    from vexora.integrations.connectors.service import CRED_PURPOSE

    fields = [
        (Connector, "credentials_encrypted", CRED_PURPOSE),
        (AIProvider, "api_key_encrypted", KEY_PURPOSE),
        (User, "mfa_secret_encrypted", MFA_PURPOSE),
        (User, "mfa_pending_secret_encrypted", MFA_PURPOSE),
    ]
    report: dict[str, Any] = {"secrets": {}, "objects": {}, "errors": []}
    for model, attr, purpose in fields:
        col = getattr(model, attr)
        rows = (await db.scalars(select(model).where(col.is_not(None)))).all()
        stale = 0
        for row in rows:
            value = getattr(row, attr)
            if not crypto.needs_rotation(value, purpose=purpose):
                continue
            stale += 1
            if not dry_run:
                try:
                    setattr(row, attr, crypto.rotate(value, purpose=purpose))
                except crypto.DecryptionError as exc:
                    report["errors"].append(f"{model.__tablename__}.{attr} {row.id}: {exc}")
        report["secrets"][f"{model.__tablename__}.{attr}"] = {"total": len(rows), "old_key": stale}
    if not dry_run:
        await db.commit()
    report["objects"] = await _objects(db, dry_run=dry_run, errors=report["errors"])
    if not dry_run:
        audit.record(
            db,
            category="configuration",
            action="security.reencrypt",
            actor=Actor.system("cli"),
            details={
                "secrets": report["secrets"],
                "objects": report["objects"],
                "errors": len(report["errors"]),
            },
        )
        await db.commit()
    return report


async def _objects(db: AsyncSession, *, dry_run: bool, errors: list[str]) -> dict[str, int]:
    """Objects in storage providers are re-sealed in place (same key, same object ID)."""
    from vexora.integrations.connectors.models import Connector
    from vexora.integrations.storage import service as storage
    from vexora.integrations.storage.models import StoredObject

    rows = (await db.scalars(select(StoredObject).where(StoredObject.backend == "s3"))).all()
    out = {"total": len(rows), "old_key": 0, "rewritten": 0}
    stores: dict[Any, Any] = {}
    try:
        for o in rows:
            c = await db.get(Connector, o.connector_id) if o.connector_id else None
            if c is None:
                errors.append(f"object {o.id}: its storage provider no longer exists")
                continue
            store = stores.get(c.id) or stores.setdefault(c.id, storage._build(c))
            try:
                blob = await store.get(o.object_key or "")
            except Exception as exc:
                errors.append(f"object {o.id}: {str(exc)[:200]}")
                continue
            if storage.sealed_with_current(o.id, blob):
                continue
            out["old_key"] += 1
            if dry_run:
                continue
            try:
                await store.put(o.object_key or "", storage.seal(o.id, storage.unseal(o.id, blob)))
                out["rewritten"] += 1
            except Exception as exc:
                errors.append(f"object {o.id}: {str(exc)[:200]}")
    finally:
        for s in stores.values():
            await s.aclose()
    return out
