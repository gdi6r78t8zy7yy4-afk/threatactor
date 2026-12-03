"""Ingestion health service (P3-07; queued execution P8-07/KI-016).

`trigger` is the only sanctioned manual-execution path: it resolves the connector through the
registry, inserts a 'queued' collection_run row and enqueues `run_collection` on the arq queue.
It NEVER collects inline — the worker adopts the queued row via the sanctioned runner. A
partial unique index (migration 0025) guarantees at most one active run per connector; a
duplicate trigger surfaces as 409 (advisory-lock serialised — partitioned tables forbid a
global unique index on connector alone). If enqueueing fails the queued row is marked failed before
the error propagates, so a dead redis can never wedge a connector with an orphaned queued row.
"""

from __future__ import annotations

import logging
from typing import Any

from arq.connections import ArqRedis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.registry import REGISTRY, ConnectorNotConfiguredError
from app.core.errors import ConflictError, NotFoundError, ServiceUnavailableError

_LOG = logging.getLogger(__name__)


async def list_runs(
    engine: AsyncEngine,
    status_filter: str | None = None,
    connector_filter: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit}
    if status_filter:
        clauses.append("status = :status")
        params["status"] = status_filter
    if connector_filter:
        clauses.append("connector = :connector")
        params["connector"] = connector_filter
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(f"SELECT count(*) AS n FROM collection_run {where}"),  # nosec B608 — const frags
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    "SELECT id, connector, status, trigger, started_at, finished_at,"
                    " records_ingested, error_summary FROM collection_run"
                    f" {where} ORDER BY started_at DESC LIMIT :limit"  # nosec B608 — const frags
                ),
                params,
            )
        ).mappings().all()
    return {"total": int(total), "items": [dict(r) for r in rows]}


async def list_sources(engine: AsyncEngine, limit: int = 100) -> dict[str, Any]:
    async with engine.begin() as conn:
        total = (await conn.execute(text("SELECT count(*) AS n FROM source"))).scalar_one()
        rows = (
            await conn.execute(
                text(
                    "SELECT id, publisher, kind, reliability, credibility, url"
                    " FROM source ORDER BY publisher LIMIT :limit"
                ),
                {"limit": limit},
            )
        ).mappings().all()
    return {"total": int(total), "items": [dict(r) for r in rows]}


async def trigger(engine: AsyncEngine, queue: ArqRedis, name: str) -> dict[str, Any]:
    """Enqueue one manual collection run; returns the QUEUED row (202 semantics)."""
    factory = REGISTRY.get(name)
    if factory is None:
        raise NotFoundError("Unknown connector.")
    try:  # cheap config probe — construction does no IO; worker builds its own instance
        factory(engine)
    except ConnectorNotConfiguredError as exc:
        raise ConflictError(str(exc)) from exc

    async with engine.begin() as conn:
        # collection_run is range-partitioned on started_at, so PG forbids a global unique
        # index on (connector) — dedup instead via transaction-scoped advisory lock keyed on
        # the connector name: concurrent triggers serialise, the second one sees the committed
        # queued row and gets 409. hashtext collisions only cost a spurious lock wait.
        await conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:c))"), {"c": name})
        active = (
            await conn.execute(
                text("SELECT id FROM collection_run WHERE connector = :c"
                     " AND status IN ('queued','running') LIMIT 1"),
                {"c": name},
            )
        ).first()
        if active is not None:
            raise ConflictError(f"A run for '{name}' is already queued or running.")
        row = (
            await conn.execute(
                text("INSERT INTO collection_run (connector, status, trigger)"
                     " VALUES (:c, 'queued', 'manual')"
                     " RETURNING id AS run_id, connector, status, records_ingested,"
                     " error_summary"),
                {"c": name},
            )
        ).mappings().one()

    try:
        await queue.enqueue_job("run_collection", name)
    except Exception as exc:  # noqa: BLE001 — any redis failure must not orphan the queued row
        _LOG.error("connector.trigger.enqueue_failed", extra={"connector": name, "error": str(exc)})
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE collection_run SET status = 'failed', finished_at = now(),"
                     " error_summary = :e WHERE id = :id AND status::text = 'queued'"),
                {"e": f"Enqueue failed: {type(exc).__name__}: {exc}"[:2000], "id": row["run_id"]},
            )
        raise ServiceUnavailableError("Collection could not be queued. Try again shortly.") from exc

    return dict(row)
