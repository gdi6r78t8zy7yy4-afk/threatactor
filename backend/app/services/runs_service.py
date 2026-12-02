"""Ingestion health service (P3-07): run-log queries + admin-triggered executions.

`trigger` is the only sanctioned manual-execution path: it resolves the connector through the
registry, executes via `run_connector` (the single runner entrypoint) with trigger='manual',
and returns the terminal state of the resulting collection_run row. A connector exception has
already been recorded as 'failed' by the run lifecycle — it is reported in the payload rather
than propagated, because the request's job (execute + record) succeeded either way.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.registry import REGISTRY, ConnectorNotConfiguredError
from app.connectors.runner import run_connector
from app.core.errors import ConflictError, NotFoundError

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


async def trigger(engine: AsyncEngine, name: str) -> dict[str, Any]:
    factory = REGISTRY.get(name)
    if factory is None:
        raise NotFoundError("Unknown connector.")
    try:
        connector = factory(engine)
    except ConnectorNotConfiguredError as exc:
        raise ConflictError(str(exc)) from exc

    try:
        await run_connector(engine, connector, trigger="manual")
    except Exception as exc:  # noqa: BLE001 — already recorded as failed by the run lifecycle;
        _LOG.warning("connector.trigger.failed", extra={"connector": name, "error": str(exc)})

    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT id AS run_id, connector, status, records_ingested, error_summary"
                    " FROM collection_run WHERE connector = :c ORDER BY started_at DESC LIMIT 1"
                ),
                {"c": name},
            )
        ).mappings().first()
    if row is None:  # pragma: no cover — runner always writes a row before work starts
        raise ConflictError("Connector run was not recorded.")
    return dict(row)
