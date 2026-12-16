"""Model provider adapters: Anthropic Claude (official SDK), Ollama, OpenAI-compatible.

Every adapter returns raw JSON text constrained by a JSON schema; the gateway
validates it with Pydantic. Errors are operator-readable and never contain
the API key.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

import anthropic
import httpx

from vexora.core.security import netguard
from vexora.integrations.connectors.base import CheckResult

ANTHROPIC_DEFAULT_URL = "https://api.anthropic.com"
ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-5"
# Models that accept the server-side refusal fallback (beta server-side-fallback-2026-07-01).
FALLBACK_MODELS = {
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
}
# OpenAI-compatible `reasoning_effort` values VEXORA's effort levels map onto directly.
REASONING_EFFORTS = frozenset({"low", "medium", "high"})
# Models that reject output_config.effort.
NO_EFFORT_PREFIXES = ("claude-haiku-4-5", "claude-sonnet-4-5", "claude-3")
TEST_SCHEMA = {
    "type": "object",
    "properties": {"status": {"type": "string", "enum": ["ok"]}},
    "required": ["status"],
    "additionalProperties": False,
}


@dataclass
class Completion:
    text: str
    model: str
    input_tokens: int | None  # total input tokens, cached ones included
    output_tokens: int | None
    cached_tokens: int | None = None  # input tokens served from the provider's prompt cache
    cache_write_tokens: int | None = None  # input tokens written to the cache (Anthropic)


class ProviderError(Exception):
    """Operator-readable provider failure (never contains secrets)."""


class ProviderRefusal(ProviderError):
    pass


async def guard_destination(url: str) -> None:
    """Resolve the provider host right before connecting and refuse link-local / cloud
    metadata addresses (also numeric spellings such as http://2852039166)."""
    try:
        await netguard.check_not_metadata(url)
    except netguard.UnsafeDestination as exc:
        raise ProviderError(f"unsafe destination: {exc}"[:400]) from exc


class ModelProvider(Protocol):
    kind: str
    model: str

    async def complete_json(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        schema: dict[str, Any],
        max_tokens: int,
        effort: str = "medium",
    ) -> Completion: ...

    async def test(self) -> list[CheckResult]: ...

    async def aclose(self) -> None: ...


async def structured_check(p: ModelProvider) -> CheckResult:
    """Tiny schema-constrained call proving the model returns valid JSON."""
    label = "Structured JSON output"
    t0 = time.monotonic()
    try:
        c = await p.complete_json(
            system="You are a health check. Reply with the required JSON only.",
            messages=[{"role": "user", "content": 'Return {"status": "ok"}.'}],
            schema=TEST_SCHEMA,
            max_tokens=1024,
            effort="low",
        )
    except ProviderError as exc:
        return CheckResult("structured", label, False, str(exc)[:400])
    import json

    try:
        ok = json.loads(c.text).get("status") == "ok"
    except (ValueError, AttributeError):
        ok = False
    ms = int((time.monotonic() - t0) * 1000)
    detail = (
        f"model {c.model} answered in {ms} ms" if ok else f"unexpected output: {c.text[:200]!r}"
    )
    return CheckResult("structured", label, ok, detail)


# --------------------------------------------------------------------------- #
# Anthropic Claude (official SDK)
# --------------------------------------------------------------------------- #


class AnthropicProvider:
    kind = "anthropic"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = ANTHROPIC_DEFAULT_MODEL,
        base_url: str = ANTHROPIC_DEFAULT_URL,
        timeout: float = 120.0,
        http_client: Any = None,  # tests: anthropic.DefaultAsyncHttpxClient(transport=...)
    ) -> None:
        self.model = model
        self.base_url = base_url
        self._guard = http_client is None  # an injected client is a test double
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=2,
            http_client=http_client,
        )

    async def aclose(self) -> None:
        await self._client.close()

    async def complete_json(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        schema: dict[str, Any],
        max_tokens: int,
        effort: str = "medium",
    ) -> Completion:
        output_config: dict[str, Any] = {"format": {"type": "json_schema", "schema": schema}}
        if not self.model.startswith(NO_EFFORT_PREFIXES):
            output_config["effort"] = effort
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            # The system prompt (role, rules, tool catalogue, schema) is stable across calls:
            # mark it cacheable. Shorter prefixes than the model minimum are simply not cached.
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": messages,
            "output_config": output_config,
        }
        if self._guard:
            await guard_destination(self.base_url)
        try:
            if self.model in FALLBACK_MODELS:
                # On a safety decline the API re-runs the request on a fallback model.
                resp = await self._client.beta.messages.create(
                    betas=["server-side-fallback-2026-07-01"], fallbacks="default", **params
                )
            else:
                resp = await self._client.messages.create(**params)
        except anthropic.AuthenticationError as exc:
            raise ProviderError("authentication failed: invalid API key") from exc
        except anthropic.PermissionDeniedError as exc:
            raise ProviderError("API key lacks permission for this model or workspace") from exc
        except anthropic.NotFoundError as exc:
            raise ProviderError(f"model '{self.model}' not found") from exc
        except anthropic.RateLimitError as exc:
            raise ProviderError("rate limited by the provider (HTTP 429)") from exc
        except anthropic.BadRequestError as exc:
            raise ProviderError(f"request rejected: {exc.message}"[:400]) from exc
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"provider error HTTP {exc.status_code}") from exc
        except anthropic.APITimeoutError as exc:
            raise ProviderError("request timed out") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError(f"connection failed: {exc}"[:400]) from exc
        if resp.stop_reason == "refusal":
            details = getattr(resp, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            raise ProviderRefusal(
                f"model declined the request (category: {category or 'unspecified'})"
            )
        if resp.stop_reason == "max_tokens":
            raise ProviderError("output truncated: max_tokens reached (raise the output limit)")
        text = next((b.text for b in resp.content if b.type == "text"), "")
        u = resp.usage
        read = getattr(u, "cache_read_input_tokens", None) or 0
        write = getattr(u, "cache_creation_input_tokens", None) or 0
        # Anthropic reports uncached input only; store the total like the other providers.
        return Completion(
            text,
            resp.model,
            (u.input_tokens or 0) + read + write,
            u.output_tokens,
            cached_tokens=read,
            cache_write_tokens=write,
        )

    async def test(self) -> list[CheckResult]:
        checks: list[CheckResult] = []
        if self._guard:
            try:
                await guard_destination(self.base_url)
            except ProviderError as exc:
                return [CheckResult("reachable", "Provider reachable", False, str(exc))]
        try:
            info = await self._client.models.retrieve(self.model)
        except anthropic.AuthenticationError:
            return [CheckResult("auth", "API key accepted", False, "invalid API key (HTTP 401)")]
        except anthropic.PermissionDeniedError:
            return [
                CheckResult("auth", "API key accepted", False, "API key not permitted (HTTP 403)")
            ]
        except anthropic.NotFoundError:
            checks.append(CheckResult("auth", "API key accepted", True, "key valid"))
            return [
                *checks,
                CheckResult("model", "Model available", False, f"model '{self.model}' not found"),
            ]
        except anthropic.APIConnectionError as exc:
            return [CheckResult("reachable", "Provider reachable", False, str(exc)[:400])]
        except anthropic.APIStatusError as exc:
            return [CheckResult("auth", "API key accepted", False, f"HTTP {exc.status_code}")]
        checks.append(CheckResult("reachable", "Provider reachable", True, self.base_url))
        checks.append(CheckResult("auth", "API key accepted", True, "key valid"))
        checks.append(
            CheckResult(
                "model", "Model available", True, getattr(info, "display_name", None) or self.model
            )
        )
        checks.append(await structured_check(self))
        return checks


# --------------------------------------------------------------------------- #
# HTTP providers (Ollama, OpenAI-compatible)
# --------------------------------------------------------------------------- #


class _HttpProvider:
    kind = ""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float = 120.0,
        transport: httpx.AsyncBaseTransport | None = None,  # tests only
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._guard = transport is None  # an injected transport is a test double
        headers = {"User-Agent": "vexora-gateway/0.1", "Accept": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _req(self, method: str, path: str, **kw: Any) -> httpx.Response:
        if self._guard:
            await guard_destination(self.base_url)
        try:
            return await self._client.request(method, path, **kw)
        except httpx.TimeoutException as exc:
            raise ProviderError("request timed out") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"connection failed: {exc}"[:400]) from exc

    @staticmethod
    def _status_error(r: httpx.Response) -> ProviderError:
        if r.status_code == 401:
            return ProviderError("authentication failed: invalid API key (HTTP 401)")
        if r.status_code == 403:
            return ProviderError("API key not permitted (HTTP 403)")
        if r.status_code == 404:
            return ProviderError("endpoint or model not found (HTTP 404)")
        if r.status_code == 429:
            return ProviderError("rate limited by the provider (HTTP 429)")
        try:
            body = r.json()
            err = body.get("error")
            msg = err.get("message") if isinstance(err, dict) else err
        except (ValueError, AttributeError):
            msg = None
        return ProviderError(f"HTTP {r.status_code}" + (f": {str(msg)[:300]}" if msg else ""))


class OllamaProvider(_HttpProvider):
    kind = "ollama"

    async def complete_json(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        schema: dict[str, Any],
        max_tokens: int,
        effort: str = "medium",
    ) -> Completion:
        r = await self._req(
            "POST",
            "/api/chat",
            json={
                "model": self.model,
                "messages": [{"role": "system", "content": system}, *messages],
                "stream": False,
                "format": schema,
                "options": {"num_predict": max_tokens, "temperature": 0},
            },
        )
        if r.status_code >= 400:
            raise self._status_error(r)
        body = r.json()
        if body.get("done_reason") == "length":
            raise ProviderError("output truncated: token limit reached (raise the output limit)")
        return Completion(
            (body.get("message") or {}).get("content") or "",
            str(body.get("model") or self.model),
            body.get("prompt_eval_count"),
            body.get("eval_count"),
        )

    async def test(self) -> list[CheckResult]:
        checks: list[CheckResult] = []
        try:
            v = await self._req("GET", "/api/version")
        except ProviderError as exc:
            return [CheckResult("reachable", "Ollama reachable", False, str(exc))]
        if v.status_code >= 400:
            return [CheckResult("reachable", "Ollama reachable", False, str(self._status_error(v)))]
        checks.append(
            CheckResult(
                "reachable",
                "Ollama reachable",
                True,
                f"{self.base_url}, Ollama {v.json().get('version', '?')}",
            )
        )
        if self.base_url.startswith("http://"):
            checks.append(
                CheckResult(
                    "transport",
                    "Encrypted transport",
                    True,
                    "WARNING: plain HTTP; alert data crosses the network unencrypted. "
                    "Use HTTPS (reverse proxy) or keep Ollama on the VEXORA host.",
                )
            )
        tags = await self._req("GET", "/api/tags")
        names = (
            {m.get("name") for m in (tags.json().get("models") or [])}
            if tags.status_code == 200
            else set()
        )
        wanted = {self.model, f"{self.model}:latest"}
        if not names & wanted:
            checks.append(
                CheckResult(
                    "model",
                    "Model available",
                    False,
                    f"model '{self.model}' is not pulled on this server "
                    f"(run: ollama pull {self.model})",
                )
            )
            return checks
        checks.append(CheckResult("model", "Model available", True, self.model))
        checks.append(await structured_check(self))
        return checks


class OpenAICompatibleProvider(_HttpProvider):
    kind = "openai_compatible"

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self._json_schema_supported = True
        # Reasoning models (DeepSeek, o-series, gpt-oss…) think at their own default depth unless
        # told otherwise, which can exhaust the output limit before any answer is written.
        self._reasoning_effort_supported = True

    async def complete_json(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        schema: dict[str, Any],
        max_tokens: int,
        effort: str = "medium",
    ) -> Completion:
        host = urlsplit(self.base_url).hostname or ""
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
            ("max_completion_tokens" if host == "api.openai.com" else "max_tokens"): max_tokens,
        }
        for _ in range(3):
            body["response_format"] = (
                {
                    "type": "json_schema",
                    "json_schema": {"name": "vexora_output", "schema": schema, "strict": True},
                }
                if self._json_schema_supported
                else {"type": "json_object"}
            )
            if self._reasoning_effort_supported and effort in REASONING_EFFORTS:
                body["reasoning_effort"] = effort
            else:
                body.pop("reasoning_effort", None)
            r = await self._req("POST", "/chat/completions", json=body)
            if r.status_code == 400 and self._json_schema_supported and "response_format" in r.text:
                # Server does not support JSON-schema mode: fall back to JSON mode;
                # the gateway still validates the output against the schema.
                self._json_schema_supported = False
                continue
            if r.status_code == 400 and "reasoning_effort" in body and "reasoning" in r.text:
                # Model or server without reasoning control: send the request without it.
                self._reasoning_effort_supported = False
                continue
            break
        if r.status_code >= 400:
            raise self._status_error(r)
        data = r.json()
        choice = (data.get("choices") or [{}])[0]
        if choice.get("finish_reason") == "length":
            if body.get("reasoning_effort") in ("medium", "high"):
                # A reasoning model spent the output budget thinking (some servers also cap
                # the output below max_tokens): answer again with the lightest reasoning.
                return await self.complete_json(
                    system=system,
                    messages=messages,
                    schema=schema,
                    max_tokens=max_tokens,
                    effort="low",
                )
            raise ProviderError("output truncated: token limit reached (raise the output limit)")
        msg = choice.get("message") or {}
        if msg.get("refusal"):
            raise ProviderRefusal(f"model declined the request: {str(msg['refusal'])[:200]}")
        usage = data.get("usage") or {}
        return Completion(
            msg.get("content") or "",
            str(data.get("model") or self.model),
            usage.get("prompt_tokens"),
            usage.get("completion_tokens"),
            # OpenAI and most compatible APIs: prompt_tokens_details.cached_tokens;
            # DeepSeek: prompt_cache_hit_tokens. Caching there is automatic.
            cached_tokens=(usage.get("prompt_tokens_details") or {}).get("cached_tokens")
            or usage.get("prompt_cache_hit_tokens"),
        )

    async def test(self) -> list[CheckResult]:
        checks: list[CheckResult] = []
        try:
            r = await self._req("GET", "/models")
        except ProviderError as exc:
            return [CheckResult("reachable", "Provider reachable", False, str(exc))]
        checks.append(CheckResult("reachable", "Provider reachable", True, self.base_url))
        if r.status_code in (401, 403):
            return [
                *checks,
                CheckResult("auth", "API key accepted", False, str(self._status_error(r))),
            ]
        if r.status_code == 200:
            checks.append(CheckResult("auth", "API key accepted", True, "model list readable"))
            ids = {m.get("id") for m in (r.json().get("data") or []) if isinstance(m, dict)}
            if ids and self.model not in ids:
                return [
                    *checks,
                    CheckResult(
                        "model",
                        "Model available",
                        False,
                        f"model '{self.model}' not offered by this endpoint",
                    ),
                ]
            checks.append(
                CheckResult(
                    "model",
                    "Model available",
                    True,
                    self.model if ids else f"{self.model} (endpoint does not list models)",
                )
            )
        checks.append(await structured_check(self))
        return checks
