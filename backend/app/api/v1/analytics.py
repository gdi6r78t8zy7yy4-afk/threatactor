"""Analytics read-model API (P5-03). Read-only, all roles — visualisation feeds."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_roles
from app.schemas.analytics import TargetingSummary, VulnerabilityPage
from app.services import analytics_service

router = APIRouter(tags=["analytics"])

_READERS = ("reader", "analyst", "admin")


@router.get("/targeting/summary", response_model=TargetingSummary)
async def get_targeting_summary(
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> TargetingSummary:
    return TargetingSummary.model_validate(await analytics_service.targeting_summary(engine))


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
