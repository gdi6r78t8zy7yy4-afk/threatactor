"""Ingestion health API (P3-07): run log + source reliability + admin trigger.

Run history and source reliability are operational context every authenticated role needs to
judge ingested records — reads require any role. Manual execution is ADMIN-ONLY (a triggered
run performs outbound collection and writes intelligence rows) and audited with the terminal
state so the decision trail shows outcome, not just intent.
"""

from __future__ import annotations

from typing import Any

from arq.connections import ArqRedis
from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, get_queue, require_csrf, require_roles
from app.connectors.registry import available_names
from app.schemas.runs import RunPage, SourcePage, TriggerResult
from app.services import auth_service, runs_service

router = APIRouter(prefix="/collection-runs", tags=["ingestion"])
sources_router = APIRouter(prefix="/sources", tags=["ingestion"])

_ANY_ROLE = ("reader", "analyst", "admin")
_ADMINS = ("admin",)


@router.get("", response_model=RunPage)
async def list_runs(
    status_filter: str | None = Query(default=None, alias="status"),
    connector_filter: str | None = Query(default=None, alias="connector"),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: dict[str, Any] = Depends(require_roles(*_ANY_ROLE)),
    engine: AsyncEngine = Depends(get_engine),
) -> RunPage:
    page = await runs_service.list_runs(engine, status_filter, connector_filter, limit)
    return RunPage.model_validate({**page, "connectors": available_names()})


@router.post("/{name}/trigger", response_model=TriggerResult, status_code=status.HTTP_202_ACCEPTED)
async def trigger_run(
    name: str,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_ADMINS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
    queue: ArqRedis = Depends(get_queue),
) -> TriggerResult:
    """202 + queued row (KI-016): collection happens on the worker, never in-request."""
    row = await runs_service.trigger(engine, queue, name)
    await auth_service.audit(
        engine, "connector.trigger", actor_user_id=principal["user_id"],
        target_type="collection_run", target_id=str(row["run_id"]),
        details={"connector": name, "status": row["status"]},
        request_id=request.scope.get("request_id"),
    )
    return TriggerResult.model_validate(row)


@sources_router.get("", response_model=SourcePage)
async def list_sources(
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_ANY_ROLE)),
    engine: AsyncEngine = Depends(get_engine),
) -> SourcePage:
    page = await runs_service.list_sources(engine, limit)
    return SourcePage.model_validate(page)
