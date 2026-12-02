"""Entity resolution API (P3-06): candidate queue + admin-only merge decisions.

Detection scans and all merge decisions are ADMIN-ONLY (analysts may inspect candidates,
never decide — merges change the canonical actor graph). Reads require any role; state
changes require CSRF after authn. Everything is audited with full decision context.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.entity_merges import (
    CandidatePage,
    DenyBody,
    EntityCandidateRow,
    MergeRow,
    ScanResult,
)
from app.services import auth_service, entity_merge_service

router = APIRouter(prefix="/entity-candidates", tags=["entity-resolution"])
merges_router = APIRouter(prefix="/entity-merges", tags=["entity-resolution"])

# Merge-queue governance surface: analysts may inspect, only admins decide. Readers have no
# need to browse pending duplicate suggestions (red contract test enforces 403).
_READERS = ("analyst", "admin")
_ADMINS = ("admin",)


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


async def _audit(
    engine: AsyncEngine, action: str, principal: dict[str, Any], target_id: str,
    request: Request, details: dict[str, Any] | None = None,
) -> None:
    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type="entity_merge",
        target_id=target_id, details=details, request_id=_request_id(request),
    )


@router.get("", response_model=CandidatePage)
async def list_candidates(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> CandidatePage:
    page = await entity_merge_service.list_candidates(engine, status_filter, limit)
    return CandidatePage.model_validate(page)


@router.post("/scan", response_model=ScanResult)
async def scan(
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_ADMINS)),
    engine: AsyncEngine = Depends(get_engine),
    _csrf: None = Depends(require_csrf),
) -> ScanResult:
    created = await entity_merge_service.scan_candidates(engine)
    await _audit(
        engine, "entity_candidate.scan", principal, "scan", request, {"new_pairs": created}
    )
    return ScanResult(pairs_found=created)


@router.post("/{candidate_id}/approve", response_model=MergeRow)
async def approve(
    candidate_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_ADMINS)),
    engine: AsyncEngine = Depends(get_engine),
    _csrf: None = Depends(require_csrf),
) -> MergeRow:
    merge = await entity_merge_service.approve_candidate(engine, candidate_id, principal["user_id"])
    await _audit(
        engine, "entity_merge.approve", principal, merge["id"], request,
        {
            "candidate_id": str(candidate_id),
            "winner_id": merge["winner_id"],
            "loser_id": merge["loser_id"],
            "moved_aliases": len(merge["merge_data"]["moved_aliases"]),
            "moved_external_ids": len(merge["merge_data"]["moved_external_ids"]),
        },
    )
    return MergeRow.model_validate(merge)


@router.post("/{candidate_id}/deny", response_model=EntityCandidateRow | dict[str, Any])
async def deny(
    candidate_id: UUID,
    body: DenyBody,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_ADMINS)),
    engine: AsyncEngine = Depends(get_engine),
    _csrf: None = Depends(require_csrf),
) -> dict[str, Any]:
    result = await entity_merge_service.deny_candidate(
        engine, candidate_id, principal["user_id"], body.reason
    )
    await _audit(
        engine, "entity_merge.deny", principal, str(candidate_id), request,
        {"reason": body.reason},
    )
    return result


@merges_router.post("/{merge_id}/revert", response_model=MergeRow)
async def revert(
    merge_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_ADMINS)),
    engine: AsyncEngine = Depends(get_engine),
    _csrf: None = Depends(require_csrf),
) -> MergeRow:
    result = await entity_merge_service.revert_merge(engine, merge_id, principal["user_id"])
    await _audit(
        engine, "entity_merge.revert", principal, str(merge_id), request,
        {"loser_id": result["loser_id"]},
    )
    return MergeRow.model_validate(result)
