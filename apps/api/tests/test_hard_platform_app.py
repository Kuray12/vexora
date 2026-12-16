"""Hardening of the application shell: request body cap (H60), fail-closed environment
(H62), credentialed-CORS wildcard refusal (H63), syslog receiver bounds (H55, H56)."""

from __future__ import annotations

import asyncio
import secrets
import uuid
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from vexora.api.body_limit import MIB, BodyLimitMiddleware
from vexora.config import Settings
from vexora.integrations.syslog import receiver as rx_mod
from vexora.integrations.syslog.receiver import Receiver, Route

# --------------------------------------------------------------------------- H60 body cap


def test_upload_paths_keep_their_larger_caps() -> None:
    m = BodyLimitMiddleware(app=None, default=2 * MIB)  # type: ignore[arg-type]
    assert m.limit_for("/api/v1/auth/login") == 2 * MIB
    assert m.limit_for(f"/api/v1/incidents/{uuid.uuid4()}/evidence") == 55 * MIB
    assert m.limit_for("/api/v1/incidents/x/evidence/extra") == 2 * MIB
    assert m.limit_for("/api/v1/knowledge") == 16 * MIB
    assert m.limit_for("/api/v1/system/updates/bundle") > 8 * 1024 * MIB


async def test_declared_oversize_body_is_refused_before_the_app(app) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        r = await c.post(
            "/api/v1/auth/login",
            content=b"{" + b" " * (2 * MIB) + b"}",
            headers={"Content-Type": "application/json"},
        )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


async def test_chunked_oversize_body_is_cut_off(app) -> None:  # type: ignore[no-untyped-def]
    sent = {"bytes": 0}

    async def body() -> AsyncIterator[bytes]:
        yield b'{"identifier": "'
        for _ in range(64):  # 4 MiB in total, never announced
            sent["bytes"] += 65536
            yield b"a" * 65536
        yield b'"}'

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        r = await c.post(
            "/api/v1/auth/login", content=body(), headers={"Content-Type": "application/json"}
        )
    assert r.status_code == 413, r.text


async def test_normal_and_upload_requests_pass(app) -> None:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        r = await c.post("/api/v1/auth/login", json={"identifier": "nobody", "password": "x" * 12})
        assert r.status_code != 413
        big = await c.post(
            f"/api/v1/incidents/{uuid.uuid4()}/evidence",
            files={"file": ("e.bin", b"\0" * (3 * MIB), "application/octet-stream")},
        )
        assert big.status_code != 413  # 3 MiB is fine on the evidence path (auth fails first)


# --------------------------------------------------------------------------- H62 / H63 config


def _settings(**kw: object) -> Settings:
    base: dict[str, object] = {
        "secret_key": secrets.token_urlsafe(48),
        "database_url": "postgresql+asyncpg://u:p@127.0.0.1:5432/x",
    }
    return Settings(_env_file=None, **(base | kw))  # type: ignore[call-arg, arg-type]


def test_unset_environment_means_production_guards(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("VEXORA_ENVIRONMENT", raising=False)
    monkeypatch.delenv("VEXORA_COOKIE_SECURE", raising=False)
    monkeypatch.delenv("VEXORA_REDIS_URL", raising=False)
    with pytest.raises(ValidationError, match="VEXORA_REDIS_URL is required"):
        _settings()
    with pytest.raises(ValidationError, match="COOKIE_SECURE"):
        _settings(cookie_secure=False, redis_url="redis://r:6379/0")
    s = _settings(redis_url="redis://r:6379/0")
    assert s.environment == "production" and not s.is_dev


def test_explicit_development_and_test_keep_working(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("VEXORA_ENVIRONMENT", raising=False)
    for env in ("development", "test"):
        s = _settings(environment=env, cookie_secure=False, enable_docs=True)
        assert s.is_dev


@pytest.mark.parametrize(
    "origin", ["*", "https://*.example.com", "null", "*.example.com", "example.com"]
)
def test_wildcard_cors_origins_are_refused(origin: str) -> None:
    with pytest.raises(ValidationError, match="VEXORA_CORS_ORIGINS"):
        _settings(environment="test", cors_origins=[origin])


def test_exact_cors_origins_are_accepted() -> None:
    s = _settings(
        environment="test", cors_origins=["https://soc.example.com", "http://localhost:3080"]
    )
    assert s.cors_origins == ["https://soc.example.com", "http://localhost:3080"]


# --------------------------------------------------------------------------- H55 / H56 syslog


def _receiver() -> Receiver:
    r = Receiver(sessionmaker=None)
    route = Route(uuid.uuid4(), "fortinet", "high", "UTC", [])
    r.route = lambda ip: route  # type: ignore[method-assign]
    return r


def test_sender_stats_are_bounded_lru(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(rx_mod, "MAX_SENDERS", 10)
    r = _receiver()
    for i in range(50):
        r.handle(b"<134>not a security event", f"10.0.{i // 256}.{i % 256}")
    r.handle(b"<134>again", "10.0.0.45")  # seen again: becomes most recent
    assert len(r.stats.senders) == 10
    assert list(r.stats.senders)[-1] == "10.0.0.45" and "10.0.0.0" not in r.stats.senders
    assert r.stats.senders["10.0.0.45"]["received"] == 2


def test_rate_table_is_bounded(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(rx_mod, "MAX_RATE_ENTRIES", 5)
    clock = {"t": 1000.0}
    monkeypatch.setattr(rx_mod.time, "monotonic", lambda: clock["t"])
    r = _receiver()
    allowed = [r._allow(f"10.1.0.{i}") for i in range(8)]
    assert allowed == [True] * 5 + [False] * 3  # this second is full: new senders wait
    assert r._allow("10.1.0.0")  # a known sender keeps its own budget
    clock["t"] += 2
    assert r._allow("10.1.0.200")  # stale windows were pruned
    assert len(r._rate) <= 5


async def test_digit_fallback_line_too_long_is_a_connection_error() -> None:
    reader = asyncio.StreamReader(limit=64)
    reader.feed_data(b"12a" + b"x" * 500)  # looks like octet counting, then no newline
    with pytest.raises(ConnectionError, match="too long"):
        async for _ in rx_mod.frames(reader):
            pass
