"""Install, verify and manage skills. Nothing here executes skill content."""

from __future__ import annotations

import base64
import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.bundled import BUNDLED
from vexora.ai_intelligence.skills.models import Skill, TrustedPublisher
from vexora.api.errors import Conflict, NotFound, ValidationFailed
from vexora.core.audit import service as audit
from vexora.db.base import utcnow


def bundled(key: str) -> dict[str, Any]:
    for m in BUNDLED:
        if m["key"] == key:
            return m
    raise NotFound("No such skill in the catalogue")


def _review_or_fail(manifest: dict[str, Any]) -> dict[str, Any]:
    r = mf.review(manifest)
    if not r["ok"]:
        raise ValidationFailed(
            "The skill failed the security review: " + "; ".join(r["errors"])[:1500]
        )
    return r


async def install(
    db: AsyncSession,
    actor: Any,
    manifest: dict[str, Any],
    *,
    source: str,
    signature: str | None = None,
    signer_key_id: str | None = None,
    publisher_name: str | None = None,
) -> Skill:
    r = _review_or_fail(manifest)
    m = mf.Manifest.model_validate(manifest)
    if r["summary"].get("runs_code") and source not in mf.CODE_SOURCES:
        raise ValidationFailed(
            "Skills that run code are accepted only as signed packages from a trusted "
            "publisher or as custom skills.",
            code="code_not_allowed",
        )
    existing = await db.scalar(select(Skill).where(Skill.skill_key == m.key))
    if existing is not None and existing.source != source and existing.source == "bundled":
        raise Conflict(f"'{m.key}' is a VEXORA skill key; use another key.")
    if (
        existing is not None
        and source == "signed"
        and existing.source == "signed"
        and existing.signer_key_id != signer_key_id
    ):
        # Updates are bound to the publisher that signed the installed version. Another
        # trusted publisher's package needs an explicit uninstall, which also resets
        # enablement and agent assignments.
        raise Conflict(
            f"'{m.key}' is installed from another publisher's signing key; "
            "uninstall it first to switch publishers.",
            code="signer_mismatch",
        )
    row = existing or Skill(id=uuid.uuid4(), skill_key=m.key)
    previous = existing.version if existing else None
    row.name, row.version, row.publisher, row.description = (
        m.name,
        m.version,
        m.publisher,
        m.description,
    )
    if source == "signed" and publisher_name:
        # shown publisher comes from the trusted key, not the package's self-declared text
        row.publisher = publisher_name
    row.manifest, row.manifest_sha256 = manifest, mf.sha256(manifest)
    row.source, row.signature, row.signer_key_id, row.review = source, signature, signer_key_id, r
    # in-house and imported skills start disabled until an administrator enables them
    row.enabled = source not in ("custom", "skill_md")
    if previous is None and source in ("community", "skill_md"):
        defaults = list((m.provenance or {}).get("default_agents") or [])
        # skills mapped to specific SOC agents guide only those; others guide every agent
        shared = [] if any(a.startswith("copilot.") for a in defaults) else ["copilot"]
        row.agents = [*defaults, *shared]
    row.installed_by_id = actor.user_id
    row.updated_at = utcnow()
    if existing is None:
        db.add(row)
    audit.record(
        db,
        category="skills",
        action="skill.install" if previous is None else "skill.update",
        actor=actor,
        resource_type="skill",
        resource_id=row.id,
        details={
            "skill": m.key,
            "version": m.version,
            "previous_version": previous,
            "source": source,
            "sha256": row.manifest_sha256,
            "signer": signer_key_id,
            "permissions": r["summary"]["permissions"],
            "uses_ai": r["summary"]["uses_ai"],
        },
    )
    return row


async def publisher_key(db: AsyncSession, key_id: str) -> TrustedPublisher:
    p = await db.scalar(select(TrustedPublisher).where(TrustedPublisher.key_id == key_id))
    if p is None or p.revoked_at is not None:
        raise ValidationFailed(
            "The package is not signed by a trusted publisher.", code="untrusted_signer"
        )
    return p


async def inspect_package(db: AsyncSession, package: dict[str, Any]) -> dict[str, Any]:
    manifest, sig, kid = package.get("manifest"), package.get("signature"), package.get("key_id")
    if not isinstance(manifest, dict) or not isinstance(sig, str) or not isinstance(kid, str):
        raise ValidationFailed("A package is {manifest, signature, key_id}.")
    pub = await publisher_key(db, kid)
    if not mf.verify(manifest, sig, pub.public_key):
        raise ValidationFailed("The signature does not match the manifest.", code="bad_signature")
    return {
        "publisher": pub.name,
        "key_id": kid,
        "sha256": mf.sha256(manifest),
        "review": mf.review(manifest),
    }


# --------------------------------------------------------------------------- publisher tooling


def keygen() -> tuple[str, str]:
    """(private PEM, public key base64) for a new publisher."""
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pem, base64.b64encode(pub).decode()


def sign(manifest: dict[str, Any], private_pem: str) -> dict[str, Any]:
    key = serialization.load_pem_private_key(private_pem.encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("an Ed25519 private key is required")
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {
        "manifest": manifest,
        "signature": base64.b64encode(key.sign(mf.canonical(manifest))).decode(),
        "key_id": mf.key_id(base64.b64encode(pub).decode()),
    }
