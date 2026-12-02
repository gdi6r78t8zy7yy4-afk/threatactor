"""Correlation rules API (P4-04): deterministic candidate-edge scans.

POST /correlation-rules/scan runs every registered rule and mints capped, explainable
'suspected'/'pending' edges — analyst/admin only, audited. GET exposes the rule catalogue so
reviewers can see which heuristics populate their queue. Scans never accept anything; review
lives on /relationships/{id}/review.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.services import auth_service, correlation_service

router = APIRouter(prefix="/correlation-rules", tags=["correlation-rules"])

_WRITERS = ("analyst", "admin")


@router.get("")
async def list_rules(
    _principal: dict[str, Any] = Depends(require_roles("reader", "analyst", "admin")),
) -> dict[str, Any]:
    return {"items": correlation_service.rule_definitions()}


@router.post("/scan")
async def scan_rules(
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    result = await correlation_service.scan(engine)
    rid: object = request.scope.get("request_id")
    await auth_service.audit(
        engine, "correlation.scan", actor_user_id=principal["user_id"],
        target_type="correlation_scan", target_id="-", details=result,
        request_id=str(rid) if rid is not None else None,
    )
    return result
