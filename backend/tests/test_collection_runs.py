"""P3-01 collection_run log (integration tier).

Every connector run writes a start row and exactly one terminal state — success with counts,
or failed with an error summary — so operators can see what ran, when, how much it pulled and
why it broke. Red-first against migration 0005 + the runs context manager.
"""

from __future__ import annotations

from collections.abc import Iterator

import asyncpg
import pytest
from db_utils import dsn, fresh_database, pg_params

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_runs"


async def _sql(db: str, stmt: str, *args) -> list[asyncpg.Record]:  # type: ignore[type-arg]
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


@pytest.fixture(scope="module")
def runs_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


async def test_collection_run_table_exists(runs_db: str) -> None:
    rows = await _sql(
        runs_db,
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'collection_run'",
    )
    cols = {r["column_name"] for r in rows}
    expected = {"id", "connector", "status", "started_at", "finished_at", "records_ingested"}
    assert expected <= cols and "error_summary" in cols


async def test_status_enum_rejects_invalid(runs_db: str) -> None:
    with pytest.raises(asyncpg.PostgresError):
        await _sql(
            runs_db,
            "INSERT INTO collection_run (connector, status) VALUES ('x', 'banana')",
        )


async def test_successful_run_records_terminal_state(runs_db: str) -> None:
    from app.connectors.runs import collection_run

    async def body() -> int:
        return 42

    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(dsn(runs_db))
    try:
        async with collection_run(engine, "test.success") as run:
            run.record(42)
            await body()
    finally:
        await engine.dispose()

    rows = await _sql(
        runs_db,
        "SELECT status, records_ingested, finished_at IS NOT NULL AS done"
        " FROM collection_run WHERE connector = 'test.success'",
    )
    assert len(rows) == 1
    assert rows[0]["status"] == "success"
    assert rows[0]["records_ingested"] == 42
    assert rows[0]["done"]


async def test_failed_run_records_error_summary(runs_db: str) -> None:
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.connectors.runs import collection_run

    engine = create_async_engine(dsn(runs_db))
    try:
        with pytest.raises(RuntimeError):
            async with collection_run(engine, "test.boom"):
                raise RuntimeError("upstream exploded")
    finally:
        await engine.dispose()

    rows = await _sql(
        runs_db,
        "SELECT status, error_summary FROM collection_run WHERE connector = 'test.boom'",
    )
    assert len(rows) == 1
    assert rows[0]["status"] == "failed"
    assert "upstream exploded" in (rows[0]["error_summary"] or "")
