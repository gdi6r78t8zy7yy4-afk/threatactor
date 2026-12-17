"""Minimal arq worker settings so `arq app.workers.settings.WorkerSettings` starts (P1-02).

One placeholder job proves the enqueue → execute → result round-trip against real Redis;
real queue jobs arrive in later phases. Config reuses the validated pydantic-settings stack.
"""

from __future__ import annotations

import logging

from arq.connections import ArqRedis, RedisSettings
from arq.cron import cron

from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.workers.ingest import (
    ATTACK_CRON_HOUR,
    ATTACK_CRON_MINUTE,
    ATTACK_CRON_WEEKDAY,
    scheduled_ingest,
    scheduled_ingest_attack,
)
from app.workers.jobs import maintain_partitions, run_collection


async def noop_ping(ctx: ArqRedis) -> str:
    """Placeholder job proving the queue round-trip; replaced by real jobs in later phases."""
    return "pong"


settings = get_settings()

# arq installs its own stdout handler for the `arq.*` tree (the "12:00:00: Starting worker…"
# lines). KI-002: a root handler from logging.basicConfig made every one of those lines print
# TWICE. Block propagation instead — startup visibility comes from arq's own formatter; the
# app tree keeps the JSON formatter and does not propagate either.
logging.getLogger("arq").propagate = False
configure_logging(settings.log_level)
logging.getLogger("app").propagate = False


class WorkerSettings:
    """arq entry point — loaded by `arq app.workers.settings.WorkerSettings`."""

    functions = [noop_ping, run_collection]
    # KI-005 (P8-01): daily partition maintenance at 03:15 UTC — keeps audit_log and
    # collection_run ahead of the fixed window; idempotent, safe to re-run manually.
    # P9-07 (ADR-028 decision 5): daily scheduled ingestion + the weekly ATT&CK
    # pinned re-ingest. The INGEST_ENABLED gate is read by the jobs at invocation
    # (not here), so the registered set stays deterministic; the daily fire time is
    # the INGEST_HOUR/INGEST_MINUTE knobs (default 04:00 UTC, after partition
    # maintenance). The weekly ATT&CK schedule is a module constant — cadence changes
    # are ADR-level, like the ADR-015 version pin.
    cron_jobs = [
        cron(maintain_partitions, hour=3, minute=15),
        cron(scheduled_ingest, hour=settings.ingest_hour, minute=settings.ingest_minute),
        cron(
            scheduled_ingest_attack,
            weekday=ATTACK_CRON_WEEKDAY,
            hour=ATTACK_CRON_HOUR,
            minute=ATTACK_CRON_MINUTE,
        ),
    ]
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
