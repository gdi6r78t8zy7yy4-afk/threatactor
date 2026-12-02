"""collection_run lifecycle (P3-01).

`async with collection_run(engine, name)` writes the 'running' row up-front and exactly one
terminal state on exit: success (with accumulated counts) or failed (bounded error summary —
never a traceback dump; full detail stays in structured logs). A connector body may mark the
run 'partial' explicitly when some pages failed after bounded retries.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

_MAX_SUMMARY = 2000


class RunHandle:
    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.records_ingested = 0
        self.forced_status: str | None = None

    def record(self, n: int) -> None:
        self.records_ingested += n

    def mark_partial(self) -> None:
        self.forced_status = "partial"


@asynccontextmanager
async def collection_run(
    engine: AsyncEngine, connector: str, trigger: str = "scheduled"
) -> AsyncIterator[RunHandle]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("INSERT INTO collection_run (connector, status, trigger)"
                     " VALUES (:c, 'running', :t) RETURNING id"),
                {"c": connector, "t": trigger},
            )
        ).mappings().one()
    handle = RunHandle(str(row["id"]))
    try:
        yield handle
    except Exception as exc:
        await _finish(engine, handle, "failed", f"{type(exc).__name__}: {exc}"[:_MAX_SUMMARY])
        raise
    else:
        status = handle.forced_status or "success"
        await _finish(engine, handle, status, None)


async def _finish(engine: AsyncEngine, handle: RunHandle, status: str, summary: str | None) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text("UPDATE collection_run SET status = CAST(:s AS run_status),"
                 " finished_at = now(), records_ingested = :n, error_summary = :e"
                 " WHERE id = :id"),
            {
                "s": status,
                "n": handle.records_ingested,
                "e": summary,
                "id": handle.run_id,
            },
        )
