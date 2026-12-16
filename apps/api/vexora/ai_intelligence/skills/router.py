"""Skills API: installed skills, runs, marketplace catalogue, signed packages, publishers."""

from __future__ import annotations

import base64
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.skills import engine, service
from vexora.ai_intelligence.skills import manifest as mf
from vexora.ai_intelligence.skills.bundled import BUNDLED
from vexora.ai_intelligence.skills.models import Skill, SkillRun, TrustedPublisher
from vexora.ai_intelligence.skills.tools import TOOLS
from vexora.api.errors import Conflict, NotFound, PermissionDenied, RateLimited, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.base import utcnow
from vexora.db.session import get_db

router = APIRouter(prefix="/skills", tags=["skills"])
DB = Annotated[AsyncSession, Depends(get_db)]


def _needed(manifest: dict[str, Any], optional: bool = False) -> list[str]:
    """Permissions of required steps (or, with optional=True, of optional steps)."""
    return sorted(
        {
            TOOLS[s["tool"]].permission
            for s in manifest.get("steps", [])
            if s.get("tool") in TOOLS and bool(s.get("optional")) == optional
        }
    )


def _out(s: Skill, perms: frozenset[str]) -> dict[str, Any]:
    needed = _needed(s.manifest)
    return {
        "id": s.id,
        "key": s.skill_key,
        "name": s.name,
        "version": s.version,
        "publisher": s.publisher,
        "description": s.description,
        "source": s.source,
        "signer_key_id": s.signer_key_id,
        "sha256": s.manifest_sha256,
        "enabled": s.enabled,
        "inputs": s.manifest.get("inputs", {}),
        "steps": [
            {"id": x["id"], "title": x["title"], "tool": x["tool"]}
            for x in s.manifest.get("steps", [])
        ],
        "tags": s.manifest.get("tags", []),
        "review": s.review,
        "agents": s.agents or [],
        "instruction": s.source in ("skill_md", "community"),
        "runs_code": mf.uses_code(s.manifest),
        "orchestrator": _orchestrator_fit(s),
        "provenance": {
            k: (s.manifest.get("provenance") or {}).get(k)
            for k in ("license", "source_url", "repo", "commit", "roles", "categories")
        }
        if s.manifest.get("provenance")
        else None,
        "permissions": needed,
        "optional_permissions": _needed(s.manifest, optional=True),
        "can_run": not (set(needed) - set(perms)),
        "missing_permissions": sorted(set(needed) - set(perms)),
        "installed_at": s.installed_at,
        "updated_at": s.updated_at,
    }


def _orchestrator_fit(s: Skill) -> dict[str, Any] | None:
    """Whether orchestrator agents can run this tool skill automatically, and why not."""
    from vexora.ai_intelligence.skills import auto

    if s.source not in auto.TOOL_SKILL_SOURCES:
        return None
    steps = s.manifest.get("steps", [])
    refused = sorted({x["tool"] for x in steps if not x.get("optional")} - auto.ORCHESTRATOR_TOOLS)
    types = sorted(
        {
            i.get("type", "")
            for i in (s.manifest.get("inputs") or {}).values()
            if i.get("required", True) and i.get("default") in (None, "")
        }
        - set(auto.INPUT_ENTITY_TYPES)
    )
    reason = None
    if refused:
        reason = f"uses tools agents may not run automatically: {', '.join(refused)}"
    elif types:
        reason = f"needs inputs that alert entities cannot fill: {', '.join(types)}"
    skipped = sorted({x["tool"] for x in steps if x.get("optional")} - auto.ORCHESTRATOR_TOOLS)
    return {"runnable": reason is None, "reason": reason, "skipped_optional_tools": skipped}


_STEP_META = ("id", "title", "tool", "status", "reason", "duration_ms")


def _run_permissions(r: SkillRun) -> set[str] | None:
    """Permissions of the tools whose steps ran; None when a tool is unknown."""
    needed: set[str] = set()
    for step in r.steps or []:
        if step.get("status") == "skipped":
            continue
        tool = TOOLS.get(str(step.get("tool")))
        if tool is None:
            return None
        needed.add(tool.permission)
    return needed


def _may_see_data(r: SkillRun, auth: AuthContext) -> bool:
    """Inputs and outputs go to the run's owner, or to a reader holding the permission
    of every tool that produced data. Orchestrator runs have no owner."""
    if r.user_id is not None and r.user_id == auth.user.id:
        return True
    needed = _run_permissions(r)
    return needed is not None and needed <= auth.permissions


def _run_view(r: SkillRun, auth: AuthContext, full: bool = False) -> dict[str, Any]:
    if _may_see_data(r, auth):
        return _run_out(r, full=full) | {"redacted": False}
    # Error text can echo inputs or tool output, so it is withheld as well.
    d = _run_out(r) | {
        "inputs": None,
        "error": "Details hidden: you lack a permission this run used." if r.error else None,
        "redacted": True,
    }
    if full:
        d |= {
            "steps": [{k: s[k] for k in _STEP_META if k in s} for s in r.steps or []],
            "output": None,
        }
    return d


def _run_out(r: SkillRun, full: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": r.id,
        "skill_id": r.skill_id,
        "skill_key": r.skill_key,
        "skill_name": r.skill_name,
        "version": r.version,
        "inputs": r.inputs,
        "status": r.status,
        "error": r.error,
        "duration_ms": r.duration_ms,
        "origin_alert_id": r.origin_alert_id,
        "triggered_by": r.triggered_by,
        "orchestration_run_id": r.orchestration_run_id,
        "orchestration_step_seq": r.orchestration_step_seq,
        "started_at": r.started_at,
    }
    if full:
        d |= {"steps": r.steps, "output": r.output}
    return d


@router.get("/tools")
async def list_tools(
    _: AuthContext = Depends(require_permission("skills.read")),
) -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "title": t.title,
            "description": t.description,
            "permission": t.permission,
            "args": t.args,
            "ai": t.ai,
            "siem": t.siem,
            "code": t.code,
        }
        for t in TOOLS.values()
    ]


@router.get("")
async def list_skills(
    db: DB, auth: AuthContext = Depends(require_permission("skills.read"))
) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(Skill).order_by(Skill.name))).all()
    return [_out(s, auth.permissions) for s in rows]


# ---------------------------------------------------------------- runs


class RunIn(BaseModel):
    inputs: dict[str, Any] = Field(default_factory=dict)
    alert_id: uuid.UUID | None = None


@router.get("/runs", response_model=Page[dict[str, Any]])
async def list_runs(
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.read")),
    pg: PageParams = Depends(page_params),
    skill_id: uuid.UUID | None = None,
    alert_id: uuid.UUID | None = None,
    orchestration_run_id: uuid.UUID | None = None,
) -> Page[dict[str, Any]]:
    stmt = select(SkillRun)
    if skill_id:
        stmt = stmt.where(SkillRun.skill_id == skill_id)
    if alert_id:
        stmt = stmt.where(SkillRun.origin_alert_id == alert_id)
    if orchestration_run_id:
        stmt = stmt.where(SkillRun.orchestration_run_id == orchestration_run_id)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(SkillRun.started_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[_run_view(r, auth) for r in rows], total=total, page=pg.page, page_size=pg.page_size
    )


@router.get("/runs/{run_id}")
async def get_run(
    run_id: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("skills.read"))
) -> dict[str, Any]:
    r = await db.get(SkillRun, run_id)
    if r is None:
        raise NotFound("Run not found")
    return _run_view(r, auth, full=True)


# ---------------------------------------------------------------- catalogue (marketplace)


@router.get("/catalog")
async def catalog(
    db: DB, auth: AuthContext = Depends(require_permission("skills.read"))
) -> list[dict[str, Any]]:
    installed = {s.skill_key: s for s in (await db.scalars(select(Skill))).all()}
    out = []
    for m in BUNDLED:
        s = installed.get(m["key"])
        r = mf.review(m)
        out.append(
            {
                "key": m["key"],
                "name": m["name"],
                "version": m["version"],
                "publisher": m["publisher"],
                "description": m["description"],
                "tags": m.get("tags", []),
                "source": "bundled",
                "category": "VEXORA tool skills",
                "skill_id": str(s.id) if s else None,
                "enabled": bool(s and s.enabled),
                "review": r,
                "sha256": mf.sha256(m),
                "state": "available"
                if s is None
                else ("update" if s.manifest_sha256 != mf.sha256(m) else "installed"),
                "installed_version": s.version if s else None,
            }
        )
    from vexora.ai_intelligence.skills import community

    def content(man: dict[str, Any]) -> str:
        """Hash without placement metadata (category, default agents): only content updates."""
        prov = {
            k: v
            for k, v in (man.get("provenance") or {}).items()
            if k not in ("default_agents", "category")
        }
        return mf.sha256({**man, "provenance": prov})

    for e in community.catalog():
        m = community.manifest(e)
        s = installed.get(e["key"])
        out.append(
            {
                "key": e["key"],
                "name": m["name"],
                "version": m["version"],
                "publisher": e["repo"],
                "description": m["description"],
                "tags": m["tags"],
                "source": "community",
                "roles": [community.ROLE_LABEL.get(r, r) for r in e["roles"]],
                "agents": e["agents"],
                "license": e["license"],
                "url": e["url"],
                "category": e.get("category"),
                "default": bool(e.get("default", True)),
                "copilot_agents": e.get("copilot_agents") or [],
                "skill_id": str(s.id) if s else None,
                "enabled": bool(s and s.enabled),
                "review": mf.review(m),
                "sha256": mf.sha256(m),
                "state": "available"
                if s is None
                else ("update" if content(s.manifest) != content(m) else "installed"),
                "installed_version": s.version if s else None,
            }
        )
    return out


class InstallIn(BaseModel):
    accept_permissions: bool = False


@router.post("/catalog/{key}/install", status_code=201)
async def install_bundled(
    key: str,
    body: InstallIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    if not body.accept_permissions:
        raise ValidationFailed("Review and accept the skill's permissions to install it.")
    if key.startswith("community."):
        from vexora.ai_intelligence.skills import community

        e = community.entry(key)
        if e is None:
            raise NotFound("No such skill in the catalogue")
        s = await service.install(db, auth.actor, community.manifest(e), source="community")
    else:
        s = await service.install(db, auth.actor, service.bundled(key), source="bundled")
    await db.commit()
    return _out(s, auth.permissions)


class ManifestIn(BaseModel):
    manifest: dict[str, Any]


@router.post("/review")
async def review_manifest(
    body: ManifestIn, _: AuthContext = Depends(require_permission("skills.read"))
) -> dict[str, Any]:
    """Static security review of a manifest (nothing stored or executed)."""
    return {**mf.review(body.manifest), "sha256": mf.sha256(body.manifest)}


class PackageIn(BaseModel):
    package: dict[str, Any]
    accept_permissions: bool = False


@router.post("/packages/inspect")
async def inspect_package(
    body: PackageIn, db: DB, _: AuthContext = Depends(require_permission("skills.manage"))
) -> dict[str, Any]:
    return await service.inspect_package(db, body.package)


@router.post("/packages/install", status_code=201)
async def install_package(
    body: PackageIn, db: DB, auth: AuthContext = Depends(require_permission("skills.manage"))
) -> dict[str, Any]:
    info = await service.inspect_package(db, body.package)
    if not body.accept_permissions:
        raise ValidationFailed("Review and accept the skill's permissions to install it.")
    s = await service.install(
        db,
        auth.actor,
        body.package["manifest"],
        source="signed",
        signature=body.package["signature"],
        signer_key_id=info["key_id"],
        publisher_name=info["publisher"],
    )
    await db.commit()
    return _out(s, auth.permissions)


@router.post("/custom", status_code=201)
async def create_custom(
    body: ManifestIn, db: DB, auth: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    if body.manifest.get("key", "").startswith("vexora."):
        raise ValidationFailed("The 'vexora.' key prefix is reserved for VEXORA skills.")
    existing = await db.scalar(select(Skill).where(Skill.skill_key == body.manifest.get("key")))
    if existing is not None:
        raise Conflict("A skill with this key is installed; edit it instead.")
    s = await service.install(db, auth.actor, body.manifest, source="custom")
    await db.commit()
    return _out(s, auth.permissions)


class SkillMdIn(BaseModel):
    filename: str = Field(default="SKILL.md", max_length=200)
    text: str | None = Field(default=None, max_length=210_000)
    zip_b64: str | None = Field(default=None, max_length=2_800_000)
    tools: list[str] = Field(default_factory=list, max_length=10)


def _skillmd(body: SkillMdIn) -> dict[str, Any]:
    from vexora.ai_intelligence.skills import skillmd

    try:
        parsed = skillmd.parse(text=body.text, zip_b64=body.zip_b64)
        manifest = skillmd.to_manifest(parsed, body.tools or skillmd.DEFAULT_TOOLS)
    except skillmd.SkillMdError as exc:
        raise ValidationFailed(str(exc), code="skill_md_invalid") from exc
    return {
        "manifest": manifest,
        "front_matter": parsed.front,
        "body_preview": parsed.body[:4000],
        "references": sorted(parsed.references),
        "ignored": parsed.ignored,
        "license_text": parsed.license_text,
        "review": mf.review(manifest),
        "evidence_tools": list(skillmd.EVIDENCE_TOOLS),
    }


@router.post("/import/skill-md/preview")
async def preview_skill_md(
    body: SkillMdIn, _: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    """Parse and review a public SKILL.md (or .zip); nothing is stored or executed."""
    return _skillmd(body)


@router.post("/import/skill-md", status_code=201)
async def import_skill_md(
    body: SkillMdIn, db: DB, auth: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    info = _skillmd(body)
    key = info["manifest"]["key"]
    if await db.scalar(select(Skill).where(Skill.skill_key == key)):
        raise Conflict(f"'{key}' is already installed; uninstall it to import again.")
    s = await service.install(db, auth.actor, info["manifest"], source="skill_md")
    await db.commit()
    return _out(s, auth.permissions)


class RemoteIn(BaseModel):
    source: str = Field(min_length=3, max_length=500)  # skills.sh link, GitHub link, owner/repo
    path: str | None = Field(default=None, max_length=400)
    tools: list[str] = Field(default_factory=list, max_length=10)


def _remote_error(exc: Exception) -> ValidationFailed:
    import httpx

    if isinstance(exc, httpx.HTTPError):
        return ValidationFailed(
            "GitHub could not be reached from this server (no internet access?). "
            "Download the skill folder as .zip and import the file instead.",
            code="remote_unreachable",
        )
    return ValidationFailed(str(exc), code="remote_invalid")


@router.post("/import/remote/list")
async def remote_list(
    body: RemoteIn, _: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    """The SKILL.md files in the repository behind a skills.sh or GitHub link."""
    import httpx

    from vexora.ai_intelligence.skills import remote

    try:
        return await remote.list_skills(body.source)
    except (remote.RemoteError, httpx.HTTPError) as exc:
        raise _remote_error(exc) from exc


async def _remote_skillmd(body: RemoteIn) -> dict[str, Any]:
    import httpx

    from vexora.ai_intelligence.skills import remote

    try:
        got = await remote.fetch(body.source, body.path)
    except (remote.RemoteError, httpx.HTTPError) as exc:
        raise _remote_error(exc) from exc
    info = _skillmd(SkillMdIn(zip_b64=got["zip_b64"], tools=body.tools))
    info["manifest"]["provenance"] = {
        **(info["manifest"].get("provenance") or {}),
        **got["provenance"],
    }
    info["source"] = got["provenance"] | {"files": got["files"]}
    return info


@router.post("/import/remote/preview")
async def remote_preview(
    body: RemoteIn, _: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    """Read and review a remote skill at a pinned commit; nothing is stored or executed."""
    return await _remote_skillmd(body)


@router.post("/import/remote", status_code=201)
async def remote_import(
    body: RemoteIn, db: DB, auth: AuthContext = Depends(require_permission("skills.create"))
) -> dict[str, Any]:
    info = await _remote_skillmd(body)
    key = info["manifest"]["key"]
    if await db.scalar(select(Skill).where(Skill.skill_key == key)):
        raise Conflict(f"'{key}' is already installed; uninstall it to import again.")
    s = await service.install(db, auth.actor, info["manifest"], source="skill_md")
    audit.record(
        db,
        category="skills",
        action="skill.import_remote",
        actor=auth.actor,
        resource_type="skill",
        resource_id=s.id,
        details={k: info["source"][k] for k in ("repo", "commit", "path")},
    )
    await db.commit()
    return _out(s, auth.permissions)


# ---------------------------------------------------------------- remote registry


class RegistryConfigIn(BaseModel):
    url: str | None = Field(default=None, max_length=1000)


class RegistryInstallIn(BaseModel):
    key: str = Field(min_length=3, max_length=100)
    version: str | None = Field(default=None, max_length=32)
    accept_permissions: bool = False


def _registry_error(exc: Exception) -> ValidationFailed:
    return ValidationFailed(str(exc), code="registry_error")


@router.get("/registry")
async def registry_config(
    db: DB, _: AuthContext = Depends(require_permission("skills.read"))
) -> dict[str, Any]:
    from vexora.ai_intelligence.skills import registry

    return await registry.get_config(db)


@router.put("/registry")
async def configure_registry(
    body: RegistryConfigIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    from vexora.ai_intelligence.skills import registry

    try:
        out = await registry.set_config(db, auth.actor, body.url)
    except registry.RegistryError as exc:
        raise _registry_error(exc) from exc
    await db.commit()
    return out


@router.get("/registry/packages")
async def registry_packages(
    db: DB, _: AuthContext = Depends(require_permission("skills.read"))
) -> dict[str, Any]:
    """Packages in the configured registry (fetched now), with trust and install state."""
    from vexora.ai_intelligence.skills import registry

    try:
        return await registry.listing(db)
    except registry.RegistryError as exc:
        raise _registry_error(exc) from exc


@router.post("/registry/inspect")
async def registry_inspect(
    body: RegistryInstallIn,
    db: DB,
    _: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    """Download and verify a registry package and return its review (nothing installed)."""
    from vexora.ai_intelligence.skills import registry

    try:
        got = await registry.download(db, body.key, body.version)
    except registry.RegistryError as exc:
        raise _registry_error(exc) from exc
    return {**got["info"], "entry": got["entry"], "manifest": got["package"]["manifest"]}


@router.post("/registry/install", status_code=201)
async def registry_install(
    body: RegistryInstallIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    from vexora.ai_intelligence.skills import registry

    if not body.accept_permissions:
        raise ValidationFailed("Review and accept the skill's permissions to install it.")
    try:
        got = await registry.download(db, body.key, body.version)
    except registry.RegistryError as exc:
        raise _registry_error(exc) from exc
    existing = await db.scalar(select(Skill).where(Skill.skill_key == body.key))
    if existing is not None and existing.source != "signed":
        raise Conflict(f"'{body.key}' is installed from another source; uninstall it first.")
    pkg = got["package"]
    s = await service.install(
        db,
        auth.actor,
        pkg["manifest"],
        source="signed",
        signature=pkg["signature"],
        signer_key_id=got["info"]["key_id"],
        publisher_name=got["info"]["publisher"],
    )
    cfg = await registry.get_config(db)
    audit.record(
        db,
        category="skills",
        action="skill.install_registry",
        actor=auth.actor,
        resource_type="skill",
        resource_id=s.id,
        details={
            "skill": body.key,
            "version": got["entry"]["version"],
            "registry": cfg["url"],
            "download_url": got["entry"]["download_url"],
            "package_sha256": got["sha256"],
            "signer": got["info"]["key_id"],
        },
    )
    await db.commit()
    return _out(s, auth.permissions)


# ---------------------------------------------------------------- sandbox runner


@router.get("/sandbox/status")
async def sandbox_status(
    _: AuthContext = Depends(require_permission("skills.read")),
) -> dict[str, Any]:
    """Whether the optional sandbox runner for code steps is configured and alive."""
    import asyncio

    from vexora.ai_intelligence.skills import sandbox

    return await asyncio.to_thread(sandbox.status)


# ---------------------------------------------------------------- publishers


class PublisherIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    public_key: str = Field(min_length=40, max_length=100)


@router.get("/publishers")
async def list_publishers(
    db: DB, _: AuthContext = Depends(require_permission("skills.manage"))
) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(TrustedPublisher).order_by(TrustedPublisher.added_at))).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "key_id": p.key_id,
            "added_at": p.added_at,
            "revoked_at": p.revoked_at,
        }
        for p in rows
    ]


@router.post("/publishers", status_code=201)
async def add_publisher(
    body: PublisherIn, db: DB, auth: AuthContext = Depends(require_permission("skills.manage"))
) -> dict[str, Any]:
    try:
        mf.load_public_key(body.public_key.strip())
    except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
        raise ValidationFailed("Not a valid Ed25519 public key (base64 of 32 bytes).") from exc
    kid = mf.key_id(body.public_key.strip())
    if await db.scalar(select(TrustedPublisher).where(TrustedPublisher.key_id == kid)):
        raise Conflict("This key is already registered.")
    p = TrustedPublisher(
        id=uuid.uuid4(),
        name=body.name.strip(),
        key_id=kid,
        public_key=body.public_key.strip(),
        added_by_id=auth.user.id,
    )
    db.add(p)
    audit.record(
        db,
        category="skills",
        action="publisher.trust",
        actor=auth.actor,
        resource_type="skill_publisher",
        resource_id=p.id,
        details={"name": p.name, "key_id": kid},
    )
    await db.commit()
    return {"id": p.id, "name": p.name, "key_id": kid}


@router.delete("/publishers/{pid}", status_code=204)
async def revoke_publisher(
    pid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("skills.manage"))
) -> Response:
    p = await db.get(TrustedPublisher, pid)
    if p is None:
        raise NotFound("Publisher not found")
    p.revoked_at = utcnow()
    disabled = (
        await db.scalars(
            select(Skill).where(Skill.signer_key_id == p.key_id, Skill.enabled.is_(True))
        )
    ).all()
    for s in disabled:  # skills signed by a revoked key stop running
        s.enabled = False
    audit.record(
        db,
        category="skills",
        action="publisher.revoke",
        actor=auth.actor,
        resource_type="skill_publisher",
        resource_id=p.id,
        details={
            "name": p.name,
            "key_id": p.key_id,
            "skills_disabled": [s.skill_key for s in disabled],
        },
    )
    await db.commit()
    return Response(status_code=204)


AI_AGENTS_USING_SKILLS = {"triage_analyst", "investigation_analyst", "copilot"}
COPILOT = {"key": "copilot", "name": "AI Copilot", "uses_skills_now": True}


@router.get("/agents")
async def skill_agents(
    _: AuthContext = Depends(require_permission("skills.read")),
) -> list[dict[str, Any]]:
    """Agents an instruction skill can be assigned to, and whether they use it today."""
    from vexora.ai_intelligence.orchestration.agents import AGENTS

    return [
        {"key": a.key, "name": a.name, "uses_skills_now": a.key in AI_AGENTS_USING_SKILLS}
        for a in AGENTS
    ] + [COPILOT]


class AgentsIn(BaseModel):
    agents: list[str] = Field(max_length=12)


# ---------------------------------------------------------------- one skill


async def _get(db: AsyncSession, sid: uuid.UUID) -> Skill:
    s = await db.get(Skill, sid)
    if s is None:
        raise NotFound("Skill not found")
    return s


@router.get("/{sid}")
async def get_skill(
    sid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("skills.read"))
) -> dict[str, Any]:
    s = await _get(db, sid)
    return {**_out(s, auth.permissions), "manifest": s.manifest}


class EnableIn(BaseModel):
    enabled: bool


@router.post("/{sid}/enabled")
async def set_enabled(
    sid: uuid.UUID,
    body: EnableIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    s = await _get(db, sid)
    if body.enabled:
        if not mf.review(s.manifest)["ok"]:
            raise Conflict("The skill no longer passes the security review.")
        if s.source == "signed":
            pub = await service.publisher_key(db, s.signer_key_id or "")
            if not s.signature or not mf.verify(s.manifest, s.signature, pub.public_key):
                raise Conflict("The skill's signature no longer verifies.")
        if mf.uses_code(s.manifest) and s.source not in mf.CODE_SOURCES:
            raise Conflict("Only signed or custom skills may run code.")
    warnings: list[str] = []
    if body.enabled and mf.uses_code(s.manifest):
        import asyncio

        from vexora.ai_intelligence.skills import sandbox

        st = await asyncio.to_thread(sandbox.status)
        if not st["available"]:
            warnings.append(
                "This skill runs code in the sandbox, but the sandbox runner is not available "
                f"({st['reason']}). Its code steps will fail until the runner is started."
            )
    if s.enabled != body.enabled:
        s.enabled = body.enabled
        audit.record(
            db,
            category="skills",
            action="skill.enable" if body.enabled else "skill.disable",
            actor=auth.actor,
            resource_type="skill",
            resource_id=s.id,
            details={"skill": s.skill_key, "runs_code": mf.uses_code(s.manifest)},
        )
        await db.commit()
    return {**_out(s, auth.permissions), "warnings": warnings}


@router.put("/{sid}/agents")
async def set_agents(
    sid: uuid.UUID,
    body: AgentsIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.manage")),
) -> dict[str, Any]:
    from vexora.ai_intelligence.orchestration.agents import AGENTS
    from vexora.ai_intelligence.skills import auto

    s = await _get(db, sid)
    if s.source in ("skill_md", "community"):
        # instruction skills: their methodology guides these agents' AI calls
        keys = {a.key for a in AGENTS} | {"copilot"}
        unknown = sorted(set(body.agents) - keys)
    elif s.source in auto.TOOL_SKILL_SOURCES:
        # tool skills: orchestrator agents run them on the alert's entities
        fit = _orchestrator_fit(s) or {}
        if body.agents and not fit.get("runnable"):
            raise ValidationFailed(f"Agents cannot run this skill automatically: {fit['reason']}")
        unknown = sorted(set(body.agents) - {a.key for a in AGENTS})
    else:
        raise ValidationFailed("This skill cannot be assigned to agents.")
    if unknown:
        raise ValidationFailed(f"Unknown agents: {unknown}")
    before = list(s.agents or [])
    s.agents = sorted(set(body.agents))
    audit.record(
        db,
        category="skills",
        action="skill.assign_agents",
        actor=auth.actor,
        resource_type="skill",
        resource_id=s.id,
        details={"skill": s.skill_key, "before": before, "after": s.agents},
    )
    await db.commit()
    return _out(s, auth.permissions)


@router.put("/{sid}/manifest")
async def update_custom(
    sid: uuid.UUID,
    body: ManifestIn,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.update")),
) -> dict[str, Any]:
    s = await _get(db, sid)
    if s.source != "custom":
        raise Conflict(
            "Only custom skills can be edited; VEXORA and signed skills are updated by "
            "installing a new version."
        )
    if body.manifest.get("key") != s.skill_key:
        raise ValidationFailed("The skill key cannot change.")
    s = await service.install(db, auth.actor, body.manifest, source="custom")
    await db.commit()
    return _out(s, auth.permissions)


@router.delete("/{sid}", status_code=204)
async def uninstall(
    sid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("skills.manage"))
) -> Response:
    s = await _get(db, sid)
    audit.record(
        db,
        category="skills",
        action="skill.uninstall",
        actor=auth.actor,
        resource_type="skill",
        resource_id=s.id,
        details={"skill": s.skill_key, "version": s.version},
    )
    await db.delete(s)
    await db.commit()
    return Response(status_code=204)


@router.post("/{sid}/run")
async def run_skill(
    sid: uuid.UUID,
    body: RunIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("skills.execute")),
) -> dict[str, Any]:
    if not await request.app.state.rate_limiter.hit(f"skill:{auth.user.id}", 30, 600):
        raise RateLimited("Too many skill runs. Try again in a few minutes.")
    s = await _get(db, sid)
    if body.alert_id is not None and "alerts.read" not in auth.permissions:
        raise PermissionDenied("Linking a run to an alert requires alerts.read.")
    r = await engine.run(db, s, body.inputs, auth=auth, origin_alert_id=body.alert_id)
    return _run_out(r, full=True)
