"""TechniqueMapping API (P4-01): actor-scoped ATT&CK technique links.

Reads open to every role; writes are analyst/admin and audited. CSRF enforced on mutations
after authentication so unauthenticated callers get 401 before any token check.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.techniques import (
    AttackMatrixResponse,
    TechniqueMappingCreate,
    TechniqueMappingPage,
    TechniqueMappingRow,
)
from app.services import auth_service, technique_service

router = APIRouter(prefix="/actors", tags=["techniques"])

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
        engine, action, actor_user_id=principal["user_id"], target_type="technique_mapping",
        target_id=target_id, details=details, request_id=_request_id(request),
    )


@router.get("/{actor_id}/attack-matrix", response_model=AttackMatrixResponse)
async def get_attack_matrix(
    actor_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> AttackMatrixResponse:
    result = await technique_service.attack_matrix(engine, actor_id)
    return AttackMatrixResponse.model_validate(result)


@router.get("/{actor_id}/technique-mappings", response_model=TechniqueMappingPage)
async def list_mappings(
    actor_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> TechniqueMappingPage:
    page = await technique_service.list_mappings(engine, actor_id)
    return TechniqueMappingPage.model_validate(page)


@router.post(
    "/{actor_id}/technique-mappings",
    response_model=TechniqueMappingRow,
    status_code=status.HTTP_200_OK,
)
async def create_mapping(
    actor_id: UUID,
    body: TechniqueMappingCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> TechniqueMappingRow:
    row = await technique_service.create_mapping(
        engine,
        actor_id=actor_id,
        technique_id=body.technique_id,
        tactic=body.tactic,
        author_user_id=UUID(principal["user_id"]),
        first_seen=body.first_seen,
        last_seen=body.last_seen,
        evidence_ids=body.evidence_ids,
    )
    await _audit(
        engine, "technique_mapping.created", principal, str(row["id"]), request,
        {"actor_id": str(actor_id), "technique_id": body.technique_id, "tactic": body.tactic},
    )
    return TechniqueMappingRow.model_validate(row)


@router.delete(
    "/{actor_id}/technique-mappings/{mapping_id}", status_code=status.HTTP_204_NO_CONTENT
)
async def delete_mapping(
    actor_id: UUID,
    mapping_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    await technique_service.delete_mapping(engine, actor_id, mapping_id)
    await _audit(
        engine, "technique_mapping.deleted", principal, str(mapping_id), request,
        {"actor_id": str(actor_id)},
    )
