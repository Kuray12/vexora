"""AI provider lifecycle: configuration, encrypted API keys, tests, activation."""

from __future__ import annotations

import uuid
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.ai_intelligence.llm.models import AIProvider
from vexora.ai_intelligence.llm.providers import (
    ANTHROPIC_DEFAULT_MODEL,
    ANTHROPIC_DEFAULT_URL,
    AnthropicProvider,
    ModelProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
)
from vexora.api.context import Actor
from vexora.api.errors import Conflict, ValidationFailed
from vexora.core.audit import service as audit
from vexora.core.security import crypto
from vexora.db.base import utcnow

KEY_PURPOSE = "ai-provider-key"
Kind = Literal["ollama", "anthropic", "openai_compatible"]

KINDS: list[dict[str, Any]] = [
    {
        "kind": "anthropic",
        "label": "Anthropic Claude",
        "description": "Claude models through the official Anthropic API (cloud).",
        "location": "cloud",
        "default_pseudonymize": True,
        "fields": [
            {
                "key": "api_key",
                "label": "API key",
                "type": "password",
                "required": True,
                "help": "From the Anthropic Console. Stored encrypted, never shown again.",
            },
            {
                "key": "model",
                "label": "Model",
                "type": "text",
                "required": True,
                "default": ANTHROPIC_DEFAULT_MODEL,
            },
            {
                "key": "base_url",
                "label": "API URL",
                "type": "url",
                "required": False,
                "advanced": True,
                "default": ANTHROPIC_DEFAULT_URL,
            },
        ],
    },
    {
        "kind": "openai_compatible",
        "label": "OpenAI-compatible API",
        "description": "Any service exposing /v1/chat/completions (OpenAI, vLLM, LM Studio, "
        "and many cloud providers).",
        "location": "cloud or local",
        "default_pseudonymize": True,
        "fields": [
            {
                "key": "base_url",
                "label": "API base URL",
                "type": "url",
                "required": True,
                "placeholder": "https://api.openai.com/v1",
                "help": "The URL that ends before /chat/completions.",
            },
            {
                "key": "api_key",
                "label": "API key",
                "type": "password",
                "required": False,
                "help": "Required by most cloud services; stored encrypted.",
            },
            {
                "key": "model",
                "label": "Model",
                "type": "text",
                "required": True,
                "placeholder": "model name as the provider spells it",
            },
        ],
    },
    {
        "kind": "ollama",
        "label": "Ollama (local)",
        "description": "Models served by Ollama on your own infrastructure. "
        "Data stays on-premises.",
        "location": "local",
        "default_pseudonymize": False,
        "fields": [
            {
                "key": "base_url",
                "label": "Ollama URL",
                "type": "url",
                "required": True,
                "placeholder": "http://ollama-host:11434",
            },
            {
                "key": "model",
                "label": "Model",
                "type": "text",
                "required": True,
                "placeholder": "e.g. llama3.1:8b (must already be pulled)",
            },
            {
                "key": "api_key",
                "label": "Bearer token",
                "type": "password",
                "required": False,
                "advanced": True,
                "help": "Only if Ollama sits behind an authenticating proxy.",
            },
        ],
    },
]
KIND_INDEX = {k["kind"]: k for k in KINDS}


class ProviderConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    kind: Kind
    base_url: str | None = Field(default=None, max_length=300)
    model: str | None = Field(default=None, max_length=200)
    pseudonymize: bool | None = None
    max_calls_per_hour: int = Field(default=200, ge=1, le=10000)
    max_output_tokens: int = Field(default=4000, ge=256, le=64000)
    timeout_seconds: int = Field(default=120, ge=5, le=600)

    @model_validator(mode="after")
    def _defaults(self) -> ProviderConfig:
        if self.kind == "anthropic":
            self.base_url = self.base_url or ANTHROPIC_DEFAULT_URL
            self.model = self.model or ANTHROPIC_DEFAULT_MODEL
        if not self.base_url:
            raise ValueError("base_url is required for this provider kind")
        if not self.model or not self.model.strip():
            raise ValueError("model is required for this provider kind")
        self.base_url = _url(self.base_url, self.kind)
        self.model = self.model.strip()
        if self.pseudonymize is None:
            self.pseudonymize = KIND_INDEX[self.kind]["default_pseudonymize"]
        return self


def _url(v: str, kind: str) -> str:
    v = v.strip().rstrip("/")
    parts = urlsplit(v)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("the URL must be http(s)://host[:port][/path]")
    if parts.scheme == "http" and kind == "anthropic":
        raise ValueError("the Anthropic API URL must use https://")
    from vexora.core.security import netguard

    try:
        netguard.literal_check_not_metadata(v)
    except netguard.UnsafeDestination as exc:
        raise ValueError(str(exc)) from exc
    return v


class ApiKey(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_key: str | None = Field(default=None, max_length=500)

    @field_validator("api_key")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        return v.strip() if v and v.strip() else None


def check_key_policy(
    cfg: ProviderConfig, api_key: str | None, has_stored_key: bool = False
) -> None:
    if cfg.kind == "anthropic" and not (api_key or has_stored_key):
        raise ValueError("an API key is required for Anthropic")
    if (api_key or has_stored_key) and cfg.base_url and cfg.base_url.startswith("http://"):
        # Never send a credential in clear text.
        raise ValueError("an API key can only be sent over https://")


def build_provider_from(cfg: ProviderConfig, api_key: str | None, **kw: Any) -> ModelProvider:
    timeout = float(cfg.timeout_seconds)
    if cfg.kind == "anthropic":
        return AnthropicProvider(
            api_key=api_key or "",
            model=cfg.model or ANTHROPIC_DEFAULT_MODEL,
            base_url=cfg.base_url or ANTHROPIC_DEFAULT_URL,
            timeout=timeout,
            **kw,
        )
    cls = OllamaProvider if cfg.kind == "ollama" else OpenAICompatibleProvider
    return cls(
        base_url=cfg.base_url or "", model=cfg.model or "", api_key=api_key, timeout=timeout, **kw
    )


def _config_of(p: AIProvider) -> ProviderConfig:
    return ProviderConfig(
        name=p.name,
        kind=p.kind,
        base_url=p.base_url,
        model=p.model,  # type: ignore[arg-type]
        pseudonymize=p.pseudonymize,
        max_calls_per_hour=p.max_calls_per_hour,
        max_output_tokens=p.max_output_tokens,
        timeout_seconds=p.timeout_seconds,
    )


def build_provider(p: AIProvider, **kw: Any) -> ModelProvider:
    key = crypto.decrypt(p.api_key_encrypted, purpose=KEY_PURPOSE) if p.api_key_encrypted else None
    return build_provider_from(_config_of(p), key, **kw)


async def _execute_test(provider: ModelProvider) -> dict[str, Any]:
    try:
        checks = await provider.test()
    except ProviderError as exc:
        from vexora.integrations.connectors.base import CheckResult

        checks = [CheckResult("connection", "Connection", False, str(exc)[:400])]
    finally:
        await provider.aclose()
    return {
        "ok": bool(checks) and all(c.ok for c in checks),
        "checks": [c.__dict__ for c in checks],
    }


# --------------------------------------------------------------------------- #
# CRUD
# --------------------------------------------------------------------------- #


def public(p: AIProvider) -> dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "kind": p.kind,
        "base_url": p.base_url,
        "model": p.model,
        "api_key_configured": bool(p.api_key_encrypted),
        "api_key_updated_at": p.api_key_updated_at,
        "active": p.active,
        "is_default": p.is_default,
        "pseudonymize": p.pseudonymize,
        "max_calls_per_hour": p.max_calls_per_hour,
        "max_output_tokens": p.max_output_tokens,
        "timeout_seconds": p.timeout_seconds,
        "last_test_at": p.last_test_at,
        "last_test_result": p.last_test_result,
        "validated": bool((p.last_test_result or {}).get("ok")),
        "created_at": p.created_at,
    }


async def create(
    db: AsyncSession, actor: Actor, cfg: ProviderConfig, api_key: str | None
) -> AIProvider:
    from sqlalchemy import select

    if await db.scalar(select(AIProvider.id).where(AIProvider.name == cfg.name.strip())):
        raise Conflict("A provider with this name already exists.", code="provider_name_taken")
    p = AIProvider(
        id=uuid.uuid4(),
        name=cfg.name.strip(),
        kind=cfg.kind,
        base_url=cfg.base_url,
        model=cfg.model,
        api_key_encrypted=crypto.encrypt(api_key, purpose=KEY_PURPOSE) if api_key else None,
        api_key_updated_at=utcnow() if api_key else None,
        active=False,
        pseudonymize=bool(cfg.pseudonymize),
        max_calls_per_hour=cfg.max_calls_per_hour,
        max_output_tokens=cfg.max_output_tokens,
        timeout_seconds=cfg.timeout_seconds,
        created_by_id=actor.user_id,
    )
    db.add(p)
    audit.record(
        db,
        category="ai",
        action="ai_provider.create",
        actor=actor,
        resource_type="ai_provider",
        resource_id=p.id,
        details={
            "name": p.name,
            "kind": p.kind,
            "base_url": p.base_url,
            "model": p.model,
            "api_key": "set" if api_key else "none",
            "pseudonymize": p.pseudonymize,
        },
    )
    await db.commit()
    return p


async def update_provider(
    db: AsyncSession, actor: Actor, p: AIProvider, changes: dict[str, Any], api_key: ApiKey | None
) -> AIProvider:
    cfg = ProviderConfig.model_validate({**_config_of(p).model_dump(), **changes})
    if cfg.name.strip() != p.name:
        from sqlalchemy import select

        taken = await db.scalar(
            select(AIProvider.id).where(AIProvider.name == cfg.name.strip(), AIProvider.id != p.id)
        )
        if taken:
            raise Conflict("A provider with this name already exists.", code="provider_name_taken")
    if p.api_key_encrypted and api_key is None and (cfg.base_url, cfg.kind) != (p.base_url, p.kind):
        # The stored key must never follow the provider to a new destination chosen by
        # someone who cannot read it: re-enter it (or remove it) with the new URL.
        raise ValidationFailed(
            "Re-enter the API key when changing the provider URL. "
            "The stored key is never sent to a new endpoint.",
            code="credentials_required_on_endpoint_change",
        )
    new_key = api_key.api_key if api_key is not None else None
    check_key_policy(cfg, new_key, has_stored_key=bool(p.api_key_encrypted) and api_key is None)
    diff = {
        k: {"before": getattr(p, k), "after": v}
        for k, v in cfg.model_dump().items()
        if getattr(p, k) != v
    }
    # Anything that changes where data goes or which model answers needs a new test.
    retest = bool({"kind", "base_url", "model"} & set(diff)) or api_key is not None
    for k, v in diff.items():
        setattr(p, k, v["after"])
    if api_key is not None:
        p.api_key_encrypted = crypto.encrypt(new_key, purpose=KEY_PURPOSE) if new_key else None
        p.api_key_updated_at = utcnow()
        diff["api_key"] = "rotated" if new_key else "removed"
    if retest:
        p.last_test_result = None
    if diff:
        audit.record(
            db,
            category="ai",
            action="ai_provider.update",
            actor=actor,
            resource_type="ai_provider",
            resource_id=p.id,
            details={"changes": diff},
        )
        await db.commit()
    return p


async def run_test(db: AsyncSession, actor: Actor, p: AIProvider) -> dict[str, Any]:
    try:
        provider = build_provider(p)
    except (crypto.DecryptionError, ValueError) as exc:
        result = {
            "ok": False,
            "checks": [
                {"key": "config", "label": "Configuration", "ok": False, "detail": str(exc)[:400]}
            ],
        }
    else:
        result = await _execute_test(provider)
    p.last_test_at = utcnow()
    p.last_test_result = result
    audit.record(
        db,
        category="ai",
        action="ai_provider.test",
        actor=actor,
        outcome="success" if result["ok"] else "failure",
        resource_type="ai_provider",
        resource_id=p.id,
        details={"checks": [(c["key"], c["ok"]) for c in result["checks"]]},
    )
    await db.commit()
    return result


async def test_draft(actor: Actor, cfg: ProviderConfig, api_key: str | None) -> dict[str, Any]:
    """Test unsaved settings; nothing is stored, the key is used for this call only."""
    result = await _execute_test(build_draft(cfg, api_key))
    await audit.record_now(
        category="ai",
        action="ai_provider.test_draft",
        actor=actor,
        outcome="success" if result["ok"] else "failure",
        details={
            "kind": cfg.kind,
            "base_url": cfg.base_url,
            "model": cfg.model,
            "checks": [(c["key"], c["ok"]) for c in result["checks"]],
        },
    )
    return result


def build_draft(cfg: ProviderConfig, api_key: str | None) -> ModelProvider:
    return build_provider_from(cfg, api_key)


async def set_active(db: AsyncSession, actor: Actor, p: AIProvider, active: bool) -> AIProvider:
    if active and not (p.last_test_result or {}).get("ok"):
        raise Conflict(
            "Run a successful connection test before activating.", code="provider_untested"
        )
    p.active = active
    if not active:
        p.is_default = False
    # keep exactly one default among enabled providers
    others = (
        await db.scalars(
            select(AIProvider).where(AIProvider.active.is_(True), AIProvider.id != p.id)
        )
    ).all()
    if active and not any(o.is_default for o in others):
        p.is_default = True
    if not active and others and not any(o.is_default for o in others):
        others[0].is_default = True
    audit.record(
        db,
        category="ai",
        action="ai_provider.activate" if active else "ai_provider.deactivate",
        actor=actor,
        resource_type="ai_provider",
        resource_id=p.id,
        details={"name": p.name, "kind": p.kind, "model": p.model},
    )
    await db.commit()
    return p


async def set_default(db: AsyncSession, actor: Actor, p: AIProvider) -> AIProvider:
    if not p.active:
        raise Conflict(
            "Enable the provider before making it the default.", code="provider_disabled"
        )
    await db.execute(update(AIProvider).where(AIProvider.id != p.id).values(is_default=False))
    p.is_default = True
    audit.record(
        db,
        category="ai",
        action="ai_provider.default",
        actor=actor,
        resource_type="ai_provider",
        resource_id=p.id,
        details={"name": p.name, "model": p.model},
    )
    await db.commit()
    return p
