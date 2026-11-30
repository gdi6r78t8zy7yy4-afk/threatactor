"""Health endpoints.

Public by design (secure-development skill: health/auth are the only implicit-public surfaces).
RBAC dependencies land with P1-04/P1-05; every non-health route added after this file must
declare one explicitly.

* `GET /api/v1/healthz` — liveness: process is up, touches no dependency.
* `GET /api/v1/readyz`  — readiness: Postgres AND Redis reachable, else 503 with per-dependency
  state. Bodies never contain DSNs, hostnames or exception text.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app import __version__
from app.core.config import Settings
from app.schemas.health import DependencyState, HealthResponse, ReadinessResponse

logger = logging.getLogger("app.readiness")

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse:
    """Liveness probe — must answer 200 even when every dependency is down."""
    return HealthResponse(status="ok", version=__version__)


async def check_database(engine: AsyncEngine, timeout_seconds: float) -> DependencyState:
    try:
        async with asyncio.timeout(timeout_seconds):
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        return "ok"
    except TimeoutError:
        logger.warning("readiness.database_timeout")
        return "timeout"
    except Exception:  # noqa: BLE001 — boundary probe; never propagate dependency internals
        logger.warning("readiness.database_unavailable")
        return "error"


async def check_redis(redis_client: Redis, timeout_seconds: float) -> DependencyState:
    try:
        async with asyncio.timeout(timeout_seconds):
            await redis_client.ping()
        return "ok"
    except TimeoutError:
        logger.warning("readiness.redis_timeout")
        return "timeout"
    except Exception:  # noqa: BLE001 — boundary probe; never propagate dependency internals
        logger.warning("readiness.redis_unavailable")
        return "error"


@router.get(
    "/readyz",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
async def readyz(request: Request) -> JSONResponse:
    settings: Settings = request.app.state.settings
    timeout = settings.health_check_timeout_seconds

    postgres_state, redis_state = await asyncio.gather(
        check_database(request.app.state.db_engine, timeout),
        check_redis(request.app.state.redis, timeout),
    )
    checks: dict[str, DependencyState] = {"postgres": postgres_state, "redis": redis_state}
    healthy = all(state == "ok" for state in checks.values())

    body = ReadinessResponse(
        status="ok" if healthy else "unavailable",
        checks=checks,
    )
    return JSONResponse(status_code=200 if healthy else 503, content=body.model_dump())
