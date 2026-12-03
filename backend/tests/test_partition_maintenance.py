"""P8-01 (KI-005): automated monthly-partition maintenance for audit_log + collection_run.

Both tables are range-partitioned with a fixed window ending 2027-12 plus a DEFAULT catch-all:
inserts never fail, but post-window rows silently pile into the default partition and pruning
dies. Fix = idempotent SQL function ensure_future_partitions(months_ahead) + daily arq cron job.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from db_utils import dsn, fresh_database, pg_params

pytestmark = pytest.mark.integration

DB = "threatactors_p801_parts"


@pytest.fixture(scope="module")
def parts_db() -> Iterator[str]:
    yield from fresh_database(DB)


async def _sql(db: str, stmt: str):  # type: ignore[no-untyped-def]
    import asyncpg

    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return await conn.fetch(stmt)
    finally:
        await conn.close()


async def test_ensure_future_partitions_creates_explicit_partitions(parts_db: str) -> None:
    await _sql(parts_db, "SELECT ensure_future_partitions(60)")
    names = {
        r["relname"]
        for r in await _sql(
            parts_db,
            "SELECT relname FROM pg_class WHERE relname ~ '^audit_log_\\d{4}_\\d{2}$'",
        )
    }
    # 60 months ahead must reach well past the fixed 2027-12 window.
    late = [n for n in names if n > "audit_log_2028"]
    assert late, f"no post-window partitions among {sorted(names)[:3]}…"


async def test_far_future_row_routes_to_explicit_partition_not_default(parts_db: str) -> None:
    await _sql(parts_db, "SELECT ensure_future_partitions(60)")
    rows = await _sql(
        parts_db,
        "INSERT INTO audit_log (action, created_at) VALUES ('test.partition_probe',"
        " '2031-06-15T00:00:00Z') RETURNING tableoid::regclass AS part",
    )
    assert str(rows[0]["part"]) == "audit_log_2031_06"


async def test_ensure_future_partitions_is_idempotent(parts_db: str) -> None:
    q = "SELECT relname FROM pg_class WHERE relname ~ '^collection_run_\\d{4}_\\d{2}$'"
    await _sql(parts_db, "SELECT ensure_future_partitions(24)")
    before = len(await _sql(parts_db, q))
    await _sql(parts_db, "SELECT ensure_future_partitions(24)")  # must not raise on existing names
    after = len(await _sql(parts_db, q))
    assert before == after


async def test_worker_job_creates_partitions(
    parts_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The arq job body must run standalone (own engine from settings) — that is what cron calls."""
    monkeypatch.setenv("DATABASE_URL", dsn(parts_db))
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        # Drop a far-future partition created by earlier tests so this run must recreate it —
        # otherwise the assertion would pass vacuously.
        await _sql(parts_db, "DROP TABLE IF EXISTS audit_log_2031_06")
        from app.workers.jobs import maintain_partitions

        summary = await maintain_partitions(None, months_ahead=60)
        assert "audit_log" in summary and "collection_run" in summary
        parts = {
            r["relname"]
            for r in await _sql(
                parts_db,
                "SELECT relname FROM pg_class WHERE relname ~ '^audit_log_\\d{4}_\\d{2}$'",
            )
        }
        assert any(n > "audit_log_2028" for n in parts)
    finally:
        get_settings.cache_clear()


def test_worker_settings_register_cron_job() -> None:
    """KI-016 context: worker had only noop_ping — this is its first real cron job."""
    from app.workers.settings import WorkerSettings

    jobs = getattr(WorkerSettings, "cron_jobs", None)
    assert jobs, "WorkerSettings must register cron_jobs"
    assert any(getattr(j.coroutine, "__name__", "") == "maintain_partitions" for j in jobs)
