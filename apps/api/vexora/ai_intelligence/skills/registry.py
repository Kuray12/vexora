"""Remote skill registry: an administrator-configured index of signed skill packages.

The index is a JSON document at an https URL::

    {"schema_version": 1, "name": "...", "packages": [
        {"key": "acme.ioc", "version": "1.2.0", "title": "...", "description": "...",
         "publisher_key_id": "<32 hex: sha256 of the Ed25519 key, as `vexora skill-keygen`>",
         "download_url": "https://same-host/packages/acme.ioc-1.2.0.json",
         "sha256": "<hex sha256 of the package file>"}]}

Safety:
- https only, verified TLS (httpx default), 10 s timeouts, size limits (index 1 MB,
  package 512 KB), ``netguard.check_not_metadata`` on every URL contacted;
- redirects are followed only to the same scheme, host and port (at most 3);
- package downloads must be on the index's host;
- a package installs only after its bytes match the index's sha256, its key id matches the
  index entry, and its Ed25519 signature verifies against an already trusted publisher
  (the same path as importing a package file). Untrusted publishers are listed, never
  installed. There is no default registry.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.models import Skill, TrustedPublisher
from vexora.api.context import Actor
from vexora.core.audit import service as audit
from vexora.core.security import netguard
from vexora.core.settings.models import SystemSetting
from vexora.db.base import utcnow

SETTING_KEY = "skills_registry"
TIMEOUT = 10.0
MAX_INDEX = 1_000_000
MAX_PACKAGE = 512_000
MAX_REDIRECTS = 3
_transport: httpx.AsyncBaseTransport | None = None  # tests only


class RegistryError(Exception):
    """The registry could not be used. The message is safe to show to an administrator."""


class IndexEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    key: str = Field(pattern=mf.KEY_RE)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    publisher: str | None = Field(default=None, max_length=120)
    publisher_key_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    download_url: str = Field(min_length=1, max_length=1000)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class Index(BaseModel):
    model_config = ConfigDict(extra="ignore")
    schema_version: int = 1
    name: str | None = Field(default=None, max_length=200)
    packages: list[IndexEntry] = Field(default_factory=list, max_length=500)


# --------------------------------------------------------------------------- configuration


def check_url(url: str) -> str:
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise RegistryError("the registry URL must start with https://")
    if parts.username or parts.password or parts.fragment:
        raise RegistryError("the registry URL cannot contain credentials or a fragment")
    try:
        netguard.literal_check_not_metadata(url)
    except netguard.UnsafeDestination as exc:
        raise RegistryError(str(exc)) from exc
    return url


async def get_config(db: AsyncSession) -> dict[str, Any]:
    row = await db.get(SystemSetting, SETTING_KEY)
    value = row.value if row is not None and isinstance(row.value, dict) else {}
    return {
        "url": value.get("url"),
        "updated_at": row.updated_at if row is not None else None,
    }


async def set_config(db: AsyncSession, actor: Actor, url: str | None) -> dict[str, Any]:
    new = check_url(url) if url and url.strip() else None
    row = await db.get(SystemSetting, SETTING_KEY)
    before = (row.value or {}).get("url") if row is not None else None
    if row is None:
        row = SystemSetting(key=SETTING_KEY, value={})
        db.add(row)
    row.value = {"url": new}
    row.updated_by_id = actor.user_id
    row.updated_at = utcnow()
    audit.record(
        db,
        category="skills",
        action="skills.registry_configure",
        actor=actor,
        resource_type="system_setting",
        resource_id=SETTING_KEY,
        details={"before": before, "after": new},
    )
    return {"url": new}


# --------------------------------------------------------------------------- fetching


async def _fetch(url: str, limit: int) -> bytes:
    """GET with netguard on every hop, same-host redirects only, and a size limit."""
    origin = urlsplit(url)
    current = url
    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT, follow_redirects=False, transport=_transport
        ) as http:
            for _ in range(MAX_REDIRECTS + 1):
                parts = urlsplit(current)
                if (parts.scheme, parts.hostname, parts.port or 443) != (
                    "https",
                    origin.hostname,
                    origin.port or 443,
                ):
                    raise RegistryError(
                        f"{origin.hostname} redirected to another host or scheme; refused"
                    )
                try:
                    await netguard.check_not_metadata(current)
                except netguard.UnsafeDestination as exc:
                    raise RegistryError(str(exc)) from exc
                async with http.stream("GET", current) as r:
                    if r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get("location")
                        if not loc:
                            raise RegistryError(f"{parts.hostname} sent a redirect without target")
                        current = urljoin(current, loc)
                        continue
                    if r.status_code != 200:
                        raise RegistryError(f"{parts.hostname} answered HTTP {r.status_code}")
                    declared = r.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > limit:
                        raise RegistryError(f"the response is larger than {limit // 1000} KB")
                    body = bytearray()
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > limit:
                            raise RegistryError(f"the response is larger than {limit // 1000} KB")
                    return bytes(body)
            raise RegistryError("too many redirects")
    except httpx.HTTPError as exc:
        raise RegistryError(
            f"cannot reach {urlsplit(current).hostname}: {type(exc).__name__}"
        ) from exc


async def fetch_index(url: str) -> Index:
    raw = await _fetch(check_url(url), MAX_INDEX)
    try:
        return Index.model_validate(json.loads(raw))
    except (ValueError, ValidationError) as exc:
        raise RegistryError(f"the registry index is not valid: {str(exc)[:300]}") from exc


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


async def listing(db: AsyncSession) -> dict[str, Any]:
    """The configured registry's packages with trust and install state."""
    cfg = await get_config(db)
    if not cfg["url"]:
        return {"configured": False, "url": None, "packages": []}
    index = await fetch_index(cfg["url"])
    trusted = {
        p.key_id: p
        for p in (await db.scalars(select(TrustedPublisher))).all()
        if p.revoked_at is None
    }
    installed = {s.skill_key: s for s in (await db.scalars(select(Skill))).all()}
    out = []
    for e in index.packages:
        pub = trusted.get(e.publisher_key_id)
        s = installed.get(e.key)
        reason = (
            None
            if pub is not None
            else "publisher key is not trusted (Skill Marketplace -> Trusted publishers)"
        )
        if s is None:
            state = "available"
        elif s.source != "signed":
            state = "conflict"  # a VEXORA, custom or imported skill uses this key
        elif s.signer_key_id != e.publisher_key_id:
            # updates are bound to the key that signed the installed version
            state = "conflict"
            reason = "installed from another publisher's key; uninstall it first to switch"
        elif _vkey(e.version) > _vkey(s.version):
            state = "update"
        else:
            state = "installed"
        out.append(
            {
                **e.model_dump(),
                "trusted": pub is not None,
                "trusted_publisher": pub.name if pub else None,
                "installed_version": s.version if s else None,
                "state": state,
                "can_install": pub is not None and state in ("available", "update"),
                "installed_signer_key_id": s.signer_key_id if s else None,
                "reason": reason,
            }
        )
    return {"configured": True, "url": cfg["url"], "name": index.name, "packages": out}


async def download(db: AsyncSession, key: str, version: str | None = None) -> dict[str, Any]:
    """Download and verify a package listed in the registry. Returns {entry, package, info}."""
    from vexora.ai_intelligence.skills import service

    cfg = await get_config(db)
    if not cfg["url"]:
        raise RegistryError("no skill registry is configured")
    index = await fetch_index(cfg["url"])
    matches = [e for e in index.packages if e.key == key and version in (None, e.version)]
    if not matches:
        raise RegistryError(f"'{key}' is not in the registry")
    entry = max(matches, key=lambda e: _vkey(e.version))
    url = urljoin(cfg["url"], entry.download_url)
    if urlsplit(url).hostname != urlsplit(cfg["url"]).hostname:
        raise RegistryError("packages must be downloaded from the registry's own host")
    raw = await _fetch(url, MAX_PACKAGE)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != entry.sha256:
        raise RegistryError(
            f"the downloaded package does not match the registry's sha256 ({digest[:12]}…)"
        )
    try:
        package = json.loads(raw)
    except ValueError as exc:
        raise RegistryError("the package is not JSON") from exc
    if not isinstance(package, dict) or package.get("key_id") != entry.publisher_key_id:
        raise RegistryError("the package is signed by another key than the registry lists")
    manifest = package.get("manifest")
    if not isinstance(manifest, dict) or (manifest.get("key"), manifest.get("version")) != (
        entry.key,
        entry.version,
    ):
        raise RegistryError("the package's key or version differs from the registry entry")
    info = await service.inspect_package(db, package)  # trusted publisher + signature
    return {"entry": entry.model_dump(), "package": package, "info": info, "sha256": digest}
