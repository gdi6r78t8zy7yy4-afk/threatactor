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
    INGEST_CRON_TIMEOUT_SECONDS,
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

    # F-18-04: explicit so the slot budget is visible and changeable deliberately.
    # The waiting ingest cron occupies ONE worker slot for its whole lifetime (it
    # waits for the legs to drain before returning); the run_collection jobs it
    # enqueues need the rest. arq's default is 10 (≥9 slots for the legs);
    # max_jobs < 2 starves scheduled ingestion — every firing → TIMEOUT.
    max_jobs = 10
    # KI-005 (P8-01): daily partition maintenance at 03:15 UTC — keeps audit_log and
    # collection_run ahead of the fixed window; idempotent, safe to re-run manually.
    # P9-07 (ADR-028 decision 5): daily scheduled ingestion + the weekly ATT&CK
    # pinned re-ingest. The INGEST_ENABLED gate is read by the jobs at invocation
    # (not here), so the registered set stays deterministic; the daily fire time is
    # the INGEST_HOUR/INGEST_MINUTE knobs (default 04:00 UTC, after partition
    # maintenance). The weekly ATT&CK schedule is a module constant — cadence changes
    # are ADR-level, like the ADR-015 version pin.
    #
    # F-18-02: both ingest crons set timeout=INGEST_CRON_TIMEOUT_SECONDS explicitly.
    # cron() defaults timeout=None, which falls back to arq's Worker.job_timeout
    # (default 300s, arq worker.py:204) — BELOW the jobs' internal wait deadline
    # RUN_TIMEOUT_SECONDS (900s). Without an explicit timeout, a firing running past
    # 300s is cancelled MID-WAIT by arq, before the internal deadline can publish its
    # TIMEOUT(ok=false) status (the TIMEOUT token would be production-dead code, and a
    # slow firing would leave the previous day's ok=true file serving PASS for up to
    # 48h). The unit pin test_ingest_cron_timeouts_exceed_internal_deadline guards the
    # relationship. (maintain_partitions is fast and needs no explicit timeout.)
    cron_jobs = [
        cron(maintain_partitions, hour=3, minute=15),
        cron(
            scheduled_ingest,
            hour=settings.ingest_hour,
            minute=settings.ingest_minute,
            timeout=INGEST_CRON_TIMEOUT_SECONDS,
        ),
        cron(
            scheduled_ingest_attack,
            weekday=ATTACK_CRON_WEEKDAY,
            hour=ATTACK_CRON_HOUR,
            minute=ATTACK_CRON_MINUTE,
            timeout=INGEST_CRON_TIMEOUT_SECONDS,
        ),
    ]
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
