"""Attribution statement API (P4-06).

Statements are created whole (question, hypotheses, ACH matrix, alternatives) and thereafter
only their level may change — always with a rationale that lands in the audit trail. Reads
open to every role; writes analyst/admin, CSRF-guarded, audited.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.attribution import (
    AttributionStatementCreate,
    AttributionStatementPage,
    AttributionStatementRow,
    LevelPatch,
)
from app.services import attribution_service, auth_service

router = APIRouter(prefix="/attribution-statements", tags=["attribution"])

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
        engine, action, actor_user_id=principal["user_id"],
        target_type="attribution_statement", target_id=target_id, details=details,
        request_id=_request_id(request),
    )


@router.get("", response_model=AttributionStatementPage)
async def list_statements(
    actor_id: UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> AttributionStatementPage:
    page = await attribution_service.list_statements(engine, actor_id=actor_id, limit=limit)
    return AttributionStatementPage.model_validate(page)


@router.post(
    "", response_model=AttributionStatementRow, status_code=status.HTTP_201_CREATED
)
async def create_statement(
    body: AttributionStatementCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> AttributionStatementRow:
    row = await attribution_service.create(
        engine,
        question=body.question, subject_actor_id=body.subject_actor_id, level=body.level,
        hypotheses=[h.model_dump() for h in body.hypotheses], ach_matrix=body.ach_matrix,
        alternatives_considered=body.alternatives_considered, evidence_ids=body.evidence_ids,
        analyst_id=UUID(principal["user_id"]),
    )
    await _audit(
        engine, "attribution_statement.created", principal, str(row["id"]), request,
        {"level": body.level, "hypotheses": len(body.hypotheses)},
    )
    return AttributionStatementRow.model_validate(row)


@router.get("/{statement_id}", response_model=AttributionStatementRow)
async def get_statement(
    statement_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> AttributionStatementRow:
    row = await attribution_service.get_one(engine, statement_id)
    return AttributionStatementRow.model_validate(row)


@router.post("/{statement_id}/level", response_model=AttributionStatementRow)
async def set_statement_level(
    statement_id: UUID,
    body: LevelPatch,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> AttributionStatementRow:
    row = await attribution_service.set_level(
        engine, statement_id, body.level, body.rationale
    )
    await _audit(
        engine, "attribution_statement.leveled", principal, str(statement_id), request,
        {"level": body.level, "rationale": body.rationale},
    )
    return AttributionStatementRow.model_validate(row)
