"""Signed release manifests and the update feed.

A release is a JSON manifest signed with Clarus-IT's Ed25519 release key:

    {"manifest": {...}, "signature": "<base64>", "key_id": "<sha256 of the public key>"}

The manifest pins every container image by its image ID (the sha256 of the image
configuration), so the updater can prove that what it runs is exactly what was signed,
whether the image came from a registry or from an offline bundle.

A feed (one per channel) is ``{"channel": "stable", "releases": [<signed release>, ...]}``,
hosted as a static file anywhere reachable over HTTPS. Platforms only ever pull from it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError

KEYS_DIR = Path(__file__).parent / "release_keys"
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
IMAGE_ID = r"^sha256:[0-9a-f]{64}$"


class ReleaseError(Exception):
    """A release or feed that must not be trusted or applied (message is safe to show)."""


class Image(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ref: str = Field(min_length=3, max_length=300)  # registry/repo:tag (pull reference)
    id: str = Field(pattern=IMAGE_ID)  # docker image ID; verified after pull / load


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    product: Literal["vexora"] = "vexora"
    version: str = Field(pattern=SEMVER.pattern)
    channel: Literal["stable", "beta"] = "stable"
    released_at: str = Field(max_length=40)
    min_upgrade_from: str = Field(default="0.0.0", pattern=SEMVER.pattern)
    severity: Literal["security", "bugfix", "feature"] = "feature"
    summary: str = Field(max_length=500)
    notes: str = Field(default="", max_length=20_000)  # release notes (markdown)
    images: dict[Literal["api", "web", "updater"], Image]


# --------------------------------------------------------------------------- versions


def parse(v: str) -> tuple[Any, ...]:
    """Sort key for a semantic version; a release sorts after its own pre-releases.

    Pre-release identifiers compare numerically when numeric, else as text, numeric first
    (semver 11). Unparseable versions sort lowest.
    """
    m = SEMVER.match((v or "").strip().removesuffix("-dev"))
    if not m:
        return (0, 0, 0, 0, ())
    pre = m.group(4)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in (pre or "").split(".") if p)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, ids)


def newer(a: str, b: str) -> bool:
    """True when version a is newer than b."""
    return parse(a) > parse(b)


# --------------------------------------------------------------------------- signing


def canonical(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def key_id(public_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]


def public_b64(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def trusted_keys() -> dict[str, Ed25519PublicKey]:
    """Release keys baked into this image, plus any listed in VEXORA_UPDATE_TRUSTED_KEYS."""
    raw: list[str] = []
    if KEYS_DIR.is_dir():
        raw += [f.read_text(encoding="utf-8").strip() for f in sorted(KEYS_DIR.glob("*.pub"))]
    raw += [
        k.strip() for k in os.environ.get("VEXORA_UPDATE_TRUSTED_KEYS", "").split(",") if k.strip()
    ]
    out = {}
    for k in raw:
        try:
            out[key_id(k)] = Ed25519PublicKey.from_public_bytes(base64.b64decode(k))
        except (ValueError, TypeError):
            continue
    return out


def sign(manifest: dict[str, Any], private_pem: str) -> dict[str, Any]:
    key = serialization.load_pem_private_key(private_pem.encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ReleaseError("the release key must be an Ed25519 private key")
    m = Manifest.model_validate(manifest).model_dump()
    return {
        "manifest": m,
        "signature": base64.b64encode(key.sign(canonical(m))).decode(),
        "key_id": key_id(public_b64(key.public_key())),
    }


def keygen() -> tuple[str, str]:
    """(private PEM, public base64) for a new release signing key."""
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return pem, public_b64(k.public_key())


def verify(signed: dict[str, Any], keys: dict[str, Ed25519PublicKey] | None = None) -> Manifest:
    """The manifest of a signed release, or ReleaseError. Never trusts an unsigned field."""
    keys = trusted_keys() if keys is None else keys
    if not keys:
        raise ReleaseError("no trusted release key is configured in this installation")
    try:
        manifest, sig, kid = signed["manifest"], signed["signature"], signed["key_id"]
    except (KeyError, TypeError) as exc:
        raise ReleaseError("not a signed VEXORA release") from exc
    pub = keys.get(kid)
    if pub is None:
        raise ReleaseError(f"release signed by an unknown key ({str(kid)[:16]})")
    try:
        pub.verify(base64.b64decode(sig), canonical(manifest))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ReleaseError("release signature is invalid (tampered or wrong key)") from exc
    try:
        return Manifest.model_validate(manifest)
    except ValidationError as exc:
        raise ReleaseError(f"release manifest is malformed: {exc.errors()[0]['msg']}") from exc


# --------------------------------------------------------------------------- feed


def plan(
    feed: dict[str, Any], current: str, keys: dict[str, Ed25519PublicKey] | None = None
) -> dict[str, Any]:
    """Newest release reachable from ``current``: verified releases only.

    If the newest release requires a newer starting version (``min_upgrade_from``), the
    newest *intermediate* release that can be installed now is offered instead.
    """
    verified: list[tuple[Manifest, dict[str, Any]]] = []
    rejected: list[str] = []
    for item in feed.get("releases") or []:
        try:
            verified.append((verify(item, keys), item))
        except ReleaseError as exc:
            rejected.append(str(exc))
    candidates = sorted(
        (x for x in verified if newer(x[0].version, current)),
        key=lambda x: parse(x[0].version),
        reverse=True,
    )
    newest = candidates[0][0] if candidates else None
    installable = next(
        ((m, s) for m, s in candidates if not newer(m.min_upgrade_from, current)), None
    )
    return {
        "current": current,
        "latest": newest.model_dump() if newest else None,
        "next": installable[0].model_dump() if installable else None,
        "next_signed": installable[1] if installable else None,
        "path_note": (
            f"{newest.version} needs {newest.min_upgrade_from} or newer first; "
            f"install {installable[0].version} now"
            if newest and installable and installable[0].version != newest.version
            else None
        ),
        "security_pending": any(m.severity == "security" for m, _ in candidates),
        "rejected": rejected[:5],
    }
