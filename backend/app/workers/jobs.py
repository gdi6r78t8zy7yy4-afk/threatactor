"""Real arq jobs (P8-01 onward; KI-016: the worker used to carry only noop_ping).

Jobs open their own engine from validated settings — the worker process is independent of the
API's lifespan state. Keep every job idempotent: cron retries and manual re-runs must be safe.
"""

from __future__ import annotations

import logging

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings

logger = logging.getLogger("app.workers.jobs")

# Daily cron keeps ~3 months of headroom ahead of now(); the fixed 2026-01..2027-12 window
# from 0002/0005 stays untouched — this only ADDS missing future partitions (KI-005).
PARTITION_MONTHS_AHEAD = 3


async def maintain_partitions(
    ctx: object | None = None, months_ahead: int = PARTITION_MONTHS_AHEAD
) -> str:
    """Create any missing monthly partitions for audit_log + collection_run.

    Returns a summary naming both tables so callers/tests can assert coverage; raises on any
    database error (arq will retry — the SQL function is idempotent).
    """
    engine = create_async_engine(get_settings().database_url)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text("SELECT ensure_future_partitions(:months)"), {"months": months_ahead}
            )
    finally:
        await engine.dispose()
    summary = (
        f"partition maintenance done: audit_log + collection_run extended "
        f"{months_ahead} months ahead of current month"
    )
    logger.info("worker.partition_maintenance", extra={"summary": summary})
    return summary
