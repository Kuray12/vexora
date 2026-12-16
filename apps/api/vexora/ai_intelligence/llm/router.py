from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.llm import service
from vexora.ai_intelligence.llm.models import AIInvocation, AIProvider
from vexora.api.errors import NotFound, RateLimited, ValidationFailed
from vexora.api.pagination import Page, PageParams, page_params
from vexora.core.audit import service as audit
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.db.session import get_db

router = APIRouter(prefix="/ai", tags=["ai"])
DB = Annotated[AsyncSession, Depends(get_db)]


class ProviderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    kind: str
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = Field(default=None, max_length=500)
    pseudonymize: bool | None = None
    max_calls_per_hour: int | None = None
    max_output_tokens: int | None = None
    timeout_seconds: int | None = None


class ProviderPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = Field(default=None, max_length=500)
    replace_api_key: bool = False  # true = set api_key (empty string removes it)
    pseudonymize: bool | None = None
    max_calls_per_hour: int | None = None
    max_output_tokens: int | None = None
    timeout_seconds: int | None = None
    active: bool | None = None


class InvocationOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    provider_name: str
    provider_kind: str
    model: str
    task: str
    run_id: uuid.UUID | None
    step_seq: int | None
    status: str
    attempts: int
    latency_ms: int | None
    input_tokens: int | None
    output_tokens: int | None
    pseudonymized: bool
    entities_masked: int
    error: str | None
    output: dict[str, Any] | None


# Holders of either permission see every user's calls in the AI call log (metadata only);
# everyone else sees their own calls and the platform's system calls (no user).
ALL_CALLS = frozenset({"ai.manage", "audit.read"})


def _invocation_out(r: AIInvocation, caller_id: uuid.UUID, *, manage: bool) -> InvocationOut:
    out = InvocationOut.model_validate(r, from_attributes=True)
    if r.user_id is None or r.user_id != caller_id:
        out.output = None  # another user's (or a system) call: metadata only
        # Error text can quote the model output or the provider's reply about the prompt.
        # Another user's: never; a system call's: only for those who manage the providers.
        if r.user_id is not None or not manage:
            out.error = None
    return out


def _invalid(exc: ValidationError | ValueError) -> ValidationFailed:
    if isinstance(exc, ValidationError):
        details = [{"loc": [str(x) for x in e["loc"]], "message": e["msg"]} for e in exc.errors()]
    else:
        details = [{"loc": ["config"], "message": str(exc)}]
    # Never echo submitted values (the API key); only location + message.
    return ValidationFailed(
        "Invalid AI provider settings.", code="invalid_ai_provider", details=details
    )


def _parse(body: ProviderIn) -> tuple[service.ProviderConfig, str | None]:
    data = body.model_dump(exclude={"api_key"}, exclude_none=True)
    try:
        cfg = service.ProviderConfig.model_validate(data)
        key = service.ApiKey(api_key=body.api_key).api_key
        service.check_key_policy(cfg, key)
    except (ValidationError, ValueError) as exc:
        raise _invalid(exc) from exc
    return cfg, key


async def _get(db: AsyncSession, pid: uuid.UUID) -> AIProvider:
    p = await db.get(AIProvider, pid)
    if p is None:
        raise NotFound("AI provider not found.")
    return p


async def _limit(request: Request, auth: AuthContext) -> None:
    if not await request.app.state.rate_limiter.hit(f"ai-provider-test:{auth.user.id}", 20, 600):
        raise RateLimited("Too many connection tests. Try again in a few minutes.")


@router.get("/provider-kinds")
async def provider_kinds(
    _: AuthContext = Depends(require_permission("ai.manage")),
) -> list[dict[str, Any]]:
    return service.KINDS


@router.get("/providers")
async def list_providers(
    db: DB, _: AuthContext = Depends(require_permission("ai.manage"))
) -> list[dict[str, Any]]:
    rows = (await db.scalars(select(AIProvider).order_by(AIProvider.created_at))).all()
    return [service.public(p) for p in rows]


@router.post("/providers", status_code=status.HTTP_201_CREATED)
async def create_provider(
    body: ProviderIn, db: DB, auth: AuthContext = Depends(require_permission("ai.manage"))
) -> dict[str, Any]:
    cfg, key = _parse(body)
    return service.public(await service.create(db, auth.actor, cfg, key))


@router.post("/provider-tests")
async def test_unsaved_provider(
    body: ProviderIn, request: Request, auth: AuthContext = Depends(require_permission("ai.manage"))
) -> dict[str, Any]:
    """Test provider settings before saving. Nothing is stored."""
    await _limit(request, auth)
    cfg, key = _parse(body)
    return await service.test_draft(auth.actor, cfg, key)


@router.get("/providers/{pid}")
async def get_provider(
    pid: uuid.UUID, db: DB, _: AuthContext = Depends(require_permission("ai.manage"))
) -> dict[str, Any]:
    return service.public(await _get(db, pid))


@router.patch("/providers/{pid}")
async def update_provider(
    pid: uuid.UUID,
    body: ProviderPatch,
    db: DB,
    auth: AuthContext = Depends(require_permission("ai.manage")),
) -> dict[str, Any]:
    p = await _get(db, pid)
    changes = body.model_dump(exclude={"api_key", "replace_api_key", "active"}, exclude_none=True)
    try:
        key = service.ApiKey(api_key=body.api_key) if body.replace_api_key else None
        await service.update_provider(db, auth.actor, p, changes, key)
    except (ValidationError, ValueError) as exc:
        await db.rollback()
        raise _invalid(exc) from exc
    if body.active is not None and body.active != p.active:
        await service.set_active(db, auth.actor, p, body.active)
    return service.public(p)


@router.post("/providers/{pid}/test")
async def test_provider(
    pid: uuid.UUID,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("ai.manage")),
) -> dict[str, Any]:
    await _limit(request, auth)
    return await service.run_test(db, auth.actor, await _get(db, pid))


@router.delete("/providers/{pid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_provider(
    pid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("ai.manage"))
) -> None:
    p = await _get(db, pid)
    audit.record(
        db,
        category="ai",
        action="ai_provider.delete",
        actor=auth.actor,
        resource_type="ai_provider",
        resource_id=p.id,
        details={"name": p.name},
    )
    await db.delete(p)  # invocation history is kept (provider_id set NULL)
    await db.commit()


@router.get("/invocations", response_model=Page[InvocationOut])
async def list_invocations(
    db: DB,
    auth: AuthContext = Depends(require_permission("ai.read")),
    pg: PageParams = Depends(page_params),
    run_id: uuid.UUID | None = None,
) -> Page[InvocationOut]:
    """The AI call log, scoped to the caller's own calls and system calls unless the caller
    holds ai.manage or audit.read. The model output and error text are returned only for the
    caller's own calls (system-call errors also for ai.manage)."""
    stmt = select(AIInvocation)
    if not (ALL_CALLS & auth.permissions):
        stmt = stmt.where(or_(AIInvocation.user_id == auth.user.id, AIInvocation.user_id.is_(None)))
    if run_id is not None:
        stmt = stmt.where(AIInvocation.run_id == run_id)
    total = await audit.count(db, stmt)
    rows = (
        await db.scalars(
            stmt.order_by(AIInvocation.created_at.desc()).offset(pg.offset).limit(pg.page_size)
        )
    ).all()
    return Page(
        items=[
            _invocation_out(r, auth.user.id, manage="ai.manage" in auth.permissions) for r in rows
        ],
        total=total,
        page=pg.page,
        page_size=pg.page_size,
    )


class RoutingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    routes: dict[str, uuid.UUID | None] = Field(default_factory=dict)
    fallback: bool = False


@router.post("/providers/{pid}/default")
async def make_default(
    pid: uuid.UUID, db: DB, auth: AuthContext = Depends(require_permission("ai.manage"))
) -> dict[str, Any]:
    return service.public(await service.set_default(db, auth.actor, await _get(db, pid)))


@router.get("/routing")
async def get_routing(
    db: DB, auth: AuthContext = Depends(require_permission("ai.read"))
) -> dict[str, Any]:
    """Which provider each task group uses now (routed, default, or none)."""
    from vexora.ai_intelligence.llm import gateway

    cfg = await gateway.routing(db)
    groups = []
    for key, label in gateway.GROUPS.items():
        p = await gateway.active_provider(db, key)
        groups.append(
            {
                "key": key,
                "label": label,
                "route": cfg["routes"].get(key),
                "effective": {"id": str(p.id), "name": p.name, "model": p.model} if p else None,
            }
        )
    return {"groups": groups, "fallback": cfg["fallback"]}


@router.put("/routing")
async def put_routing(
    body: RoutingIn, db: DB, auth: AuthContext = Depends(require_permission("ai.manage"))
) -> dict[str, Any]:
    from vexora.ai_intelligence.llm import gateway
    from vexora.core.settings.models import SystemSetting

    unknown = sorted(set(body.routes) - set(gateway.GROUPS))
    if unknown:
        raise ValidationFailed("Unknown task groups", details={"problems": unknown})
    routes = {k: str(v) for k, v in body.routes.items() if v}
    for pid in routes.values():
        p = await db.get(AIProvider, uuid.UUID(pid))
        if p is None or not p.active:
            raise ValidationFailed("Route only to enabled providers.")
    value = {"routes": routes, "fallback": body.fallback}
    row = await db.get(SystemSetting, gateway.ROUTING_KEY)
    if row is None:
        db.add(
            SystemSetting(key=gateway.ROUTING_KEY, value=value, updated_by_id=auth.actor.user_id)
        )
    else:
        row.value, row.updated_by_id = value, auth.actor.user_id
    audit.record(
        db,
        category="ai",
        action="ai_routing.update",
        actor=auth.actor,
        resource_type="ai_routing",
        resource_id="ai_routing",
        details=value,
    )
    await db.commit()
    return await get_routing(db, auth)
