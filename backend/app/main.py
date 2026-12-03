"""FastAPI application factory + lifespan.

Run with: `uvicorn app.main:app` (from backend/, venv active). OpenAPI at /openapi.json —
input for the P1-05 role×endpoint authz-matrix generator.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import cast

from arq.connections import ArqRedis
from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import create_async_engine

from app import __version__
from app.api.v1 import api_router
from app.core.config import Settings, get_settings
from app.core.error_handlers import register_error_handlers
from app.core.logging_config import configure_logging
from app.core.middleware import RequestIDMiddleware, SecurityHeadersMiddleware

logger = logging.getLogger("app.lifecycle")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)

    # Clients are created lazily-connecting; actual reachability is probed by /readyz.
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    redis_client: Redis = Redis.from_url(settings.redis_url, decode_responses=True)
    # KI-016 (P8-07): arq client for enqueueing connector jobs; execution lives in the worker.
    # Lazy like the other clients — connects on first command; /readyz probes reachability, and
    # a redis outage surfaces as a clean 503 from trigger (which marks its queued row failed).
    # from_url is inherited from redis-py and typed as Redis; it constructs cls — cast is honest.
    queue: ArqRedis = cast("ArqRedis", ArqRedis.from_url(settings.redis_url))
    app.state.db_engine = engine
    app.state.redis = redis_client
    app.state.queue = queue

    logger.info("app.startup", extra={"environment": settings.environment})
    try:
        yield
    finally:
        await engine.dispose()
        await redis_client.aclose()
        await queue.aclose()
        logger.info("app.shutdown")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="Threat Actor Analysis Platform API",
        version=__version__,
        lifespan=lifespan,
        openapi_url="/openapi.json",
    )
    app.state.settings = settings

    # Handlers before routes so every error path (including route-level 404s) is enveloped.
    register_error_handlers(app)
    app.add_middleware(RequestIDMiddleware)
    if settings.cors_origins:
        # Strict allow-list only — never "*" with credentials (secure-development).
        from fastapi.middleware.cors import CORSMiddleware

        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
            allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
        )

    # Added last ⇒ outermost: security headers wrap every response, preflight included.
    app.add_middleware(SecurityHeadersMiddleware)

    app.include_router(api_router, prefix="/api/v1")
    return app


app = create_app()
