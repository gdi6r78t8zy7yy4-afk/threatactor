"""Relationship graph feed (P5-01). Read-only; truncation contract documented in the schema."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_roles
from app.schemas.graph import GraphResponse
from app.services import graph_service

router = APIRouter(tags=["graph"])

_READERS = ("reader", "analyst", "admin")


@router.get("/actors/{actor_id}/graph", response_model=GraphResponse)
async def get_actor_graph(
    actor_id: UUID,
    depth: int = Query(default=2, ge=0, le=4),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> GraphResponse:
    result = await graph_service.actor_graph(engine, actor_id, depth)
    return GraphResponse.model_validate(result)


@router.get("/entities/{entity_type}/{entity_id}/graph", response_model=GraphResponse)
async def get_entity_graph(
    entity_type: Literal["threat_actor", "campaign"],
    entity_id: UUID,
    depth: int = Query(default=1, ge=0, le=4),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> GraphResponse:
    """Expand affordance for canvas nodes of any resolvable type (P5-06). Unknown types are
    refused at the boundary (422); missing entities 404."""
    result = await graph_service.entity_graph(engine, entity_type, entity_id, depth)
    return GraphResponse.model_validate(result)
