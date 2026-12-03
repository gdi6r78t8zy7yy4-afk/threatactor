"""Real arq jobs (P8-01 onward; KI-016: the worker used to carry only noop_ping).

Jobs open their own engine from validated settings — the worker process is independent of the
API's lifespan state. Keep every job idempotent: cron retries and manual re-runs must be safe.
"""

from __future__ import annotations

import logging

from arq.connections import ArqRedis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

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


async def _fail_queued_row(engine: AsyncEngine, run_id: str, summary: str) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE collection_run SET status = 'failed', finished_at = now(),"
                " error_summary = :e WHERE id = CAST(:id AS uuid)"
                " AND status::text IN ('queued','running')"
            ),
            {"e": summary[:2000], "id": run_id},
        )


async def run_collection(ctx: ArqRedis | None, connector_name: str) -> str:
    """Adopt and execute the queued collection_run for one connector (KI-016).

    The API enqueues only after inserting a 'queued' row — this job finds that row, adopts it
    through the sanctioned runner (single lifecycle entrypoint), and drives it to terminal.
    No queued row → no-op: stale/retried jobs must never invent runs or double-collect.
    Connector failures are recorded on the run row; we do NOT re-raise — an arq retry would
    find no queued row anyway, so a summary return keeps worker logs honest and queue clean.
    """
    engine = create_async_engine(get_settings().database_url)
    try:
        async with engine.begin() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT id FROM collection_run WHERE connector = :c"
                        " AND status::text = 'queued' ORDER BY started_at LIMIT 1"
                    ),
                    {"c": connector_name},
                )
            ).mappings().first()

        if row is None:
            logger.info("worker.run_collection.no_queued_row", extra={"connector": connector_name})
            return "no-queued-run"
        run_id = str(row["id"])

        from app.connectors.registry import REGISTRY, ConnectorNotConfiguredError
        from app.connectors.runner import run_connector

        factory = REGISTRY.get(connector_name)
        if factory is None:
            await _fail_queued_row(engine, run_id, f"Unknown connector '{connector_name}'.")
            return "unknown-connector"
        try:
            connector = factory(engine)
        except ConnectorNotConfiguredError as exc:
            await _fail_queued_row(engine, run_id, str(exc))
            return "not-configured"

        try:
            count = await run_connector(engine, connector, trigger="manual", run_id=run_id)
        except Exception as exc:  # noqa: BLE001 — terminal state already recorded by the runner
            logger.warning(
                "worker.run_collection.failed",
                extra={"connector": connector_name, "error": str(exc)},
            )
            return f"{connector_name}:failed"
        logger.info(
            "worker.run_collection.success",
            extra={"connector": connector_name, "records_ingested": count},
        )
        return f"{connector_name}:success:{count}"
    finally:
        await engine.dispose()
