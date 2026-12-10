"""Test harness.

Runs against a real PostgreSQL database (default: the ``<db>_test`` database
created by the dev compose stack). The schema is built by running the real
Alembic migrations (downgrade to base, then upgrade to head), so every test
run also validates the migrations.

All users created here are synthetic test fixtures (``*@test.vexora.invalid``).
"""

from __future__ import annotations

import asyncio
import os
import secrets
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import pytest


def _test_database_url() -> str:
    if url := os.environ.get("VEXORA_TEST_DATABASE_URL"):
        return url
    env_file = Path(__file__).resolve().parents[3] / ".env"
    values: dict[str, str] = {}
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    user = values.get("POSTGRES_USER", "vexora")
    pw = values.get("POSTGRES_PASSWORD", "")
    db = values.get("POSTGRES_DB", "vexora")
    port = values.get("POSTGRES_PORT", "5432")
    return f"postgresql+asyncpg://{user}:{pw}@127.0.0.1:{port}/{db}_test"


os.environ.update(
    {
        "VEXORA_ENVIRONMENT": "test",
        "VEXORA_SECRET_KEY": secrets.token_urlsafe(48),
        "VEXORA_DATABASE_URL": _test_database_url(),
        "VEXORA_COOKIE_SECURE": "false",
        "VEXORA_LOGIN_RATE_LIMIT_PER_IP": "10000",
        "VEXORA_LOGIN_RATE_LIMIT_PER_ACCOUNT": "10",
    }
)
os.environ.pop("VEXORA_REDIS_URL", None)
# Tests never read a developer's apps/api/.env (local VS Code run): only the values above.
from vexora import config as _config  # noqa: E402

_config.Settings.model_config["env_file"] = None

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import select  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession  # noqa: E402

from vexora.api.context import Actor  # noqa: E402
from vexora.core.identity import user_service  # noqa: E402
from vexora.core.rbac import service as rbac  # noqa: E402
from vexora.core.rbac.models import Role  # noqa: E402
from vexora.core.rbac.registry import ALL_PERMISSION_CODES  # noqa: E402
from vexora.core.security.ratelimit import MemoryRateLimiter  # noqa: E402
from vexora.db.session import dispose_engine, get_sessionmaker  # noqa: E402
from vexora.main import create_app  # noqa: E402

API_DIR = Path(__file__).resolve().parents[1]
PASSWORD = "Correct-Horse-Battery-9"
SYSTEM = Actor(user_id=None, label="test-fixture", permissions=ALL_PERMISSION_CODES)


def _alembic_config() -> Config:
    cfg = Config(str(API_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_DIR / "migrations"))
    cfg.attributes["database_url"] = os.environ["VEXORA_DATABASE_URL"]
    return cfg


@pytest.fixture(scope="session", autouse=True)
async def database() -> AsyncIterator[None]:
    cfg = _alembic_config()
    # Full down/up cycle validates both directions of every migration.
    await asyncio.to_thread(command.upgrade, cfg, "head")
    await asyncio.to_thread(command.downgrade, cfg, "base")
    await asyncio.to_thread(command.upgrade, cfg, "head")
    from vexora.ai_intelligence.orchestration.agents import sync_agents

    async with get_sessionmaker()() as db:
        await rbac.sync_registry(db)
        await sync_agents(db)
        await db.commit()
    yield
    await dispose_engine()


@pytest.fixture
async def db() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as session:
        yield session


@pytest.fixture(scope="session")
def app():  # type: ignore[no-untyped-def]
    application = create_app()
    application.state.rate_limiter = MemoryRateLimiter()
    return application


@dataclass
class FixtureUser:
    id: uuid.UUID
    email: str
    username: str
    password: str


async def make_user(
    *role_keys: str, password: str = PASSWORD, must_change: bool = False
) -> FixtureUser:
    tag = uuid.uuid4().hex[:10]
    email = f"user-{tag}@test.vexora.invalid"
    username = f"user_{tag}"
    async with get_sessionmaker()() as db:
        roles = (await db.scalars(select(Role).where(Role.key.in_(role_keys)))).all()
        assert len(roles) == len(role_keys), f"unknown roles {role_keys}"
        user, _ = await user_service.create_user(
            db,
            SYSTEM,
            email=email,
            username=username,
            full_name=f"Test User {tag}",
            role_ids=[r.id for r in roles],
            password=password,
            must_change_password=must_change,
        )
    return FixtureUser(user.id, email, username, password)


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


async def login(c: AsyncClient, user: FixtureUser, *, remember_me: bool = False) -> dict:
    r = await c.post(
        "/api/v1/auth/login",
        json={"identifier": user.email, "password": user.password, "remember_me": remember_me},
    )
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = c.cookies.get("vexora_csrf") or ""
    return r.json()


async def role_id(key: str) -> uuid.UUID:
    async with get_sessionmaker()() as db:
        rid = await db.scalar(select(Role.id).where(Role.key == key))
        assert rid
        return rid
