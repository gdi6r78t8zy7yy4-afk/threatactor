"""Weight-set registry + threat-score API (P4-07).

Reads open to every role; weight-set creation is analyst/admin, CSRF-guarded and audited.
The score endpoint returns the per-dimension breakdown pinned to the active weight set — no
composite number exists anywhere in this API.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.scoring import (
    ThreatScoreResponse,
    WeightSetCreate,
    WeightSetPage,
    WeightSetRow,
)
from app.services import auth_service, scoring_service

router = APIRouter(tags=["scoring"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


@router.get("/weight-sets", response_model=WeightSetPage)
async def list_weight_sets(
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> WeightSetPage:
    page = await scoring_service.list_weight_sets(engine)
    return WeightSetPage.model_validate(page)


@router.post("/weight-sets", response_model=WeightSetRow, status_code=status.HTTP_201_CREATED)
async def create_weight_set(
    body: WeightSetCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> WeightSetRow:
    row = await scoring_service.create_weight_set(
        engine, weights=body.weights, activate=body.activate,
        user_id=UUID(principal["user_id"]),
    )
    rid: object = request.scope.get("request_id")
    await auth_service.audit(
        engine, "weight_set.created", actor_user_id=principal["user_id"],
        target_type="weight_set", target_id=str(row["id"]),
        details={"version": row["version"], "activate": body.activate},
        request_id=str(rid) if rid is not None else None,
    )
    return WeightSetRow.model_validate(row)


@router.get("/actors/{actor_id}/threat-score", response_model=ThreatScoreResponse)
async def get_threat_score(
    actor_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ThreatScoreResponse:
    result = await scoring_service.threat_score(engine, actor_id)
    return ThreatScoreResponse.model_validate(result)
