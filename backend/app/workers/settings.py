"""Minimal arq worker settings so `arq app.workers.settings.WorkerSettings` starts (P1-02).

One placeholder job proves the enqueue → execute → result round-trip against real Redis;
real queue jobs arrive in later phases. Config reuses the validated pydantic-settings stack.
"""

from __future__ import annotations

import logging

from arq.connections import ArqRedis, RedisSettings

from app.core.config import get_settings
from app.core.logging_config import configure_logging


async def noop_ping(ctx: ArqRedis) -> str:
    """Placeholder job proving the queue round-trip; replaced by real jobs in later phases."""
    return "pong"


settings = get_settings()

# arq logs under its own `arq.*` logger tree — a root handler makes the startup line listing
# registered functions visible in container logs. The app tree keeps the JSON formatter and
# does not propagate to avoid duplicate records.
logging.basicConfig(level=settings.log_level)
configure_logging(settings.log_level)
logging.getLogger("app").propagate = False


class WorkerSettings:
    """arq entry point — loaded by `arq app.workers.settings.WorkerSettings`."""

    functions = [noop_ping]
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
