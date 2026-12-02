"""Assessment lineage + ProtectedScope APIs (P2-04).

Assessments are append-only: revision happens via supersede (new row + supersedes_id with a
mandatory override reason); no update/delete surface exists. Readers read; analysts create;
protected scopes may be added by analysts but removed only by admins. Mutations and denials
are audited.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.assessments import (
    AssessmentCreate,
    AssessmentPage,
    AssessmentRow,
    ProtectedScopeCreate,
    ProtectedScopeRow,
)
from app.services import assessment_service, auth_service

router = APIRouter(prefix="/actors/{actor_id}/assessments", tags=["assessments"])
scopes_router = APIRouter(prefix="/protected-scopes", tags=["protected-scopes"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


async def _audit(
    engine: AsyncEngine, action: str, principal: dict[str, Any], target_type: str,
    target_id: str, request: Request, details: dict[str, Any] | None = None,
) -> None:
    rid: object = request.scope.get("request_id")
    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type=target_type,
        target_id=target_id, details=details,
        request_id=str(rid) if rid is not None else None,
    )


@router.post("", response_model=AssessmentRow, status_code=status.HTTP_201_CREATED)
async def create_assessment(
    actor_id: UUID,
    body: AssessmentCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> AssessmentRow:
    require_csrf(request)
    row = await assessment_service.create_assessment(
        engine,
        actor_id,
        statement=body.statement,
        rationale=body.rationale,
        confidence=body.confidence,
        evidence_ids=body.evidence_ids,
        supersedes_id=body.supersedes_id,
        override_reason=body.override_reason,
        author_id=str(principal["user_id"]),
    )
    await _audit(
        engine, "assessment.created", principal, "threat_actor", str(actor_id), request,
        {"assessment_id": str(row["id"])},
    )
    return AssessmentRow.model_validate(row)


@router.get("", response_model=AssessmentPage)
async def list_assessments(
    actor_id: UUID,
    include_superseded: bool = False,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> AssessmentPage:
    page = await assessment_service.list_assessments(
        engine, actor_id, include_superseded=include_superseded
    )
    return AssessmentPage.model_validate(page)


# --------------------------------------------------------------------------- protected scopes


@scopes_router.get("", response_model=dict[str, list[ProtectedScopeRow]])
async def list_protected_scopes(
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    return await assessment_service.list_protected_scopes(engine)


@scopes_router.post("", response_model=ProtectedScopeRow, status_code=status.HTTP_201_CREATED)
async def add_protected_scope(
    body: ProtectedScopeCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ProtectedScopeRow:
    require_csrf(request)
    row = await assessment_service.add_protected_scope(
        engine, body.kind, body.value, body.note, str(principal["user_id"])
    )
    await _audit(
        engine, "protected_scope.added", principal, "protected_scope", str(row["id"]), request,
        {"kind": body.kind, "value": body.value},
    )
    return ProtectedScopeRow.model_validate(row)


@scopes_router.delete("/{scope_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_protected_scope(
    scope_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles("admin")),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    require_csrf(request)
    await assessment_service.delete_protected_scope(engine, scope_id)
    await _audit(
        engine, "protected_scope.deleted", principal, "protected_scope", str(scope_id), request
    )
