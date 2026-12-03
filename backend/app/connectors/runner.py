"""Single execution entrypoint for connectors (P3-03).

`run_connector` is the only sanctioned way to execute a connector: it opens the collection_run
row, runs collect(), and translates a non-zero `skipped` counter (duck-typed on the connector)
into a 'partial' terminal state. Exceptions propagate after being recorded as 'failed'.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector
from app.connectors.runs import collection_run


async def run_connector(
    engine: AsyncEngine,
    connector: BaseConnector,
    trigger: str = "scheduled",
    run_id: str | None = None,
) -> int:
    async with collection_run(engine, connector.name, trigger=trigger, run_id=run_id) as run:
        count = await connector.collect()
        run.record(count)
        if getattr(connector, "skipped", 0):
            run.mark_partial()
    return count
