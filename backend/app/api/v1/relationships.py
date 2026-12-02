"""Relationship API (P4-03): typed edges + analyst review.

Reads open to every role; creation and review are analyst/admin, CSRF-guarded and audited.
Review decisions on rule-minted edges additionally record suppression signatures (service
layer) so scans never re-mint a dismissed edge — the response always reflects current state.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.relationships import (
    RelationshipCreate,
    RelationshipPage,
    RelationshipRow,
    ReviewDecision,
)
from app.services import auth_service, relationship_service

router = APIRouter(prefix="/relationships", tags=["relationships"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


async def _audit(
    engine: AsyncEngine, action: str, principal: dict[str, Any], target_id: str,
    request: Request, details: dict[str, Any] | None = None,
) -> None:
    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type="relationship",
        target_id=target_id, details=details, request_id=_request_id(request),
    )


@router.get("", response_model=RelationshipPage)
async def list_relationships(
    src_type: str | None = Query(default=None),
    src_id: UUID | None = Query(default=None),
    dst_type: str | None = Query(default=None),
    dst_id: UUID | None = Query(default=None),
    edge_type: str | None = Query(default=None),
    review_state: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    created_by_prefix: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> RelationshipPage:
    page = await relationship_service.list_relationships(
        engine,
        src_type=src_type, src_id=src_id, dst_type=dst_type, dst_id=dst_id,
        edge_slug=edge_type, review_state_filter=review_state, confidence_filter=confidence,
        created_by_prefix=created_by_prefix, limit=limit,
    )
    return RelationshipPage.model_validate(page)


@router.get("/{relationship_id}", response_model=RelationshipRow)
async def get_relationship(
    relationship_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> RelationshipRow:
    row = await relationship_service.get_one(engine, relationship_id)
    return RelationshipRow.model_validate(row)


@router.post("", response_model=RelationshipRow, status_code=status.HTTP_201_CREATED)
async def create_relationship(
    body: RelationshipCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> RelationshipRow:
    row = await relationship_service.create(
        engine,
        src_type=body.src_type, src_id=body.src_id, dst_type=body.dst_type,
        dst_id=body.dst_id, edge_slug=body.edge_type, confidence=body.confidence,
        user_id=UUID(principal["user_id"]), rationale=body.rationale,
        asserting_party=body.asserting_party, evidence_ids=body.evidence_ids,
    )
    await _audit(
        engine, "relationship.created", principal, str(row["id"]), request,
        {"edge_type": body.edge_type, "confidence": body.confidence},
    )
    return RelationshipRow.model_validate(row)


@router.post("/{relationship_id}/review", response_model=RelationshipRow)
async def review_relationship(
    relationship_id: UUID,
    body: ReviewDecision,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> RelationshipRow:
    row = await relationship_service.review(
        engine, relationship_id, body.decision, UUID(principal["user_id"])
    )
    await _audit(
        engine, "relationship.reviewed", principal, str(relationship_id), request,
        {"decision": body.decision},
    )
    return RelationshipRow.model_validate(row)
