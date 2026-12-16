from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from sqlalchemy import text

from vexora.ai_intelligence.copilot.router import router as copilot_router
from vexora.ai_intelligence.copilot.tasks_router import router as agent_tasks_router
from vexora.ai_intelligence.knowledge.router import router as knowledge_router
from vexora.ai_intelligence.llm.router import router as ai_router
from vexora.ai_intelligence.orchestration.router import router as orchestration_router
from vexora.ai_intelligence.skills.router import router as skills_router
from vexora.ai_intelligence.telegram.router import router as telegram_router
from vexora.api.body_limit import BodyLimitMiddleware
from vexora.api.errors import install_error_handlers
from vexora.api.logging import configure_logging
from vexora.api.middleware import install_middleware
from vexora.automation.response.feed.router import router as feed_router
from vexora.automation.response.router import router as response_router
from vexora.config import get_settings
from vexora.core.audit.router import router as audit_router
from vexora.core.identity.router import auth_router, users_router
from vexora.core.identity.sso_router import idp_router, sso_router
from vexora.core.rbac.router import router as rbac_router
from vexora.core.security.ratelimit import MemoryRateLimiter, RateLimiter, RedisRateLimiter
from vexora.core.settings.router import router as settings_router
from vexora.core.system.router import router as system_router
from vexora.db.session import dispose_engine, get_engine
from vexora.integrations.connectors.router import router as integrations_router
from vexora.integrations.notify.router import router as notify_router
from vexora.reporting.dashboard.router import router as dashboard_router
from vexora.reporting.reports.router import router as reports_router
from vexora.soc_operations.alerts.router import router as alerts_router
from vexora.soc_operations.assets.router import router as assets_router
from vexora.soc_operations.correlation.router import router as correlation_router
from vexora.soc_operations.incidents.router import router as incidents_router
from vexora.soc_operations.investigations.router import router as investigations_router
from vexora.soc_operations.triage.router import router as triage_router
from vexora.threat_intelligence.brand.router import router as brand_router
from vexora.threat_intelligence.detection.library_router import router as detection_library_router
from vexora.threat_intelligence.detection.router import router as detection_router
from vexora.threat_intelligence.hunting.router import router as hunting_router
from vexora.threat_intelligence.news.router import router as news_router
from vexora.threat_intelligence.threat_intel.actors_router import router as actors_router
from vexora.threat_intelligence.threat_intel.router import router as threat_intel_router
from vexora.threat_intelligence.vulnerabilities.router import router as vulnerabilities_router

log = logging.getLogger("vexora")


def _build_rate_limiter() -> tuple[RateLimiter, Redis | None]:
    cfg = get_settings()
    if cfg.redis_url is None:
        log.warning("VEXORA_REDIS_URL not set: using in-memory rate limiter (development only)")
        return MemoryRateLimiter(), None
    client = Redis.from_url(cfg.redis_url.get_secret_value())
    return RedisRateLimiter(client), client


def create_app() -> FastAPI:
    cfg = get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        get_engine()
        limiter, redis = _build_rate_limiter()
        app.state.rate_limiter = limiter
        log.info("startup", extra={"environment": cfg.environment, "version": cfg.version})
        if cfg.environment == "development":
            log.warning(
                "VEXORA_ENVIRONMENT=development: the production configuration guards (secret "
                "strength, secure cookies, Redis, API docs) are OFF; never use it for a "
                "shared or internet-facing installation"
            )
        yield
        if redis is not None:
            await redis.aclose()
        await dispose_engine()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.version,
        lifespan=lifespan,
        docs_url="/api/docs" if cfg.enable_docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if cfg.enable_docs else None,
    )
    # Added first = innermost user middleware: no other middleware buffers bodies, and a
    # body cut off while a handler reads it surfaces as a 413 through the app's handlers
    # (raised outside BaseHTTPMiddleware's task group, which would wrap it).
    app.add_middleware(BodyLimitMiddleware, default=cfg.max_request_body_bytes)
    install_middleware(app)
    install_error_handlers(app)
    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"],
        )

    v1 = APIRouter(prefix="/api/v1")
    for r in (
        auth_router,
        sso_router,
        idp_router,
        users_router,
        rbac_router,
        audit_router,
        settings_router,
        dashboard_router,
        orchestration_router,
        reports_router,
        integrations_router,
        alerts_router,
        triage_router,
        ai_router,
        investigations_router,
        correlation_router,
        incidents_router,
        threat_intel_router,
        actors_router,
        vulnerabilities_router,
        hunting_router,
        skills_router,
        response_router,
        feed_router,
        system_router,
        agent_tasks_router,
        knowledge_router,
        news_router,
        brand_router,
        assets_router,
        telegram_router,
        notify_router,
        copilot_router,
        detection_router,
        detection_library_router,
    ):
        v1.include_router(r)
    app.include_router(v1)

    @app.get("/health/live", tags=["health"])
    async def live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", tags=["health"])
    async def ready(request: Request) -> JSONResponse:
        checks: dict[str, str] = {}
        try:
            async with get_engine().connect() as conn:
                await conn.execute(text("SELECT 1"))
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
        limiter: RateLimiter = request.app.state.rate_limiter
        checks["rate_limiter"] = "ok" if await limiter.ping() else "unavailable"
        healthy = all(v == "ok" for v in checks.values())
        return JSONResponse(
            {"status": "ok" if healthy else "degraded", "checks": checks},
            status_code=200 if healthy else 503,
        )

    return app
