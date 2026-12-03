"""Analytics read-model API (P5-03). Read-only, all roles — visualisation feeds."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_roles
from app.schemas.analytics import TargetingSummary, TopActorsResponse, VulnerabilityPage
from app.services import analytics_service

router = APIRouter(tags=["analytics"])

_READERS = ("reader", "analyst", "admin")


@router.get("/targeting/summary", response_model=TargetingSummary)
async def get_targeting_summary(
    sector: str | None = Query(default=None, min_length=1, max_length=200),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> TargetingSummary:
    body = await analytics_service.targeting_summary(engine, sector)
    return TargetingSummary.model_validate(body)


@router.get("/analytics/top-actors", response_model=TopActorsResponse)
async def get_top_actors(
    dimension: Literal["activity"] = Query(default="activity"),
    limit: int = Query(default=5, ge=1, le=50),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> TopActorsResponse:
    """Dashboard 'top actors' widget feed. Only activity is batchable server-side today —
    other dimensions need per-actor computation and are refused (422), not approximated."""
    body = await analytics_service.top_actors(engine, dimension, limit)
    return TopActorsResponse.model_validate(body)


@router.get("/vulnerabilities", response_model=VulnerabilityPage)
async def list_vulnerabilities(
    q: str | None = Query(default=None, min_length=1, max_length=200),
    ransomware: bool | None = Query(default=None),
    kev: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> VulnerabilityPage:
    page = await analytics_service.list_vulnerabilities(
        engine, q=q, ransomware=ransomware, kev=kev, limit=limit, offset=offset
    )
    return VulnerabilityPage.model_validate(page)
