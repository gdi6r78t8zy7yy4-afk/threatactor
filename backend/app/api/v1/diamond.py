"""Diamond Model + Kill Chain observation API (P4-05).

Reads open to every role; writes are analyst/admin, CSRF-guarded and audited. Instances are
created as chain links (previous_instance_id) or new thread heads; observations accept all
three states — 'absent'/'unassessable' rows carry their observability note.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.diamond import (
    DiamondInstanceCreate,
    DiamondInstancePage,
    DiamondInstanceRow,
    KillchainObservationCreate,
    KillchainObservationPage,
    KillchainObservationRow,
)
from app.services import auth_service, diamond_service

router = APIRouter(tags=["diamond"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


async def _audit(
    engine: AsyncEngine, action: str, principal: dict[str, Any], target_type: str,
    target_id: str, request: Request, details: dict[str, Any] | None = None,
) -> None:
    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type=target_type,
        target_id=target_id, details=details, request_id=_request_id(request),
    )


@router.get("/diamond-instances", response_model=DiamondInstancePage)
async def list_diamond_instances(
    thread_id: UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> DiamondInstancePage:
    page = await diamond_service.list_instances(engine, thread_id=thread_id, limit=limit)
    return DiamondInstancePage.model_validate(page)


@router.post(
    "/diamond-instances", response_model=DiamondInstanceRow, status_code=status.HTTP_201_CREATED
)
async def create_diamond_instance(
    body: DiamondInstanceCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> DiamondInstanceRow:
    row = await diamond_service.create_instance(
        engine,
        thread_id=body.thread_id, previous_instance_id=body.previous_instance_id,
        confidence=body.confidence, complexity=body.complexity, multi_stage=body.multi_stage,
        extension=body.extension, roles=[r.model_dump() for r in body.roles],
        user_id=UUID(principal["user_id"]),
    )
    await _audit(
        engine, "diamond_instance.created", principal, "diamond_instance", str(row["id"]),
        request, {"thread_id": str(row["thread_id"]), "roles": len(body.roles)},
    )
    return DiamondInstanceRow.model_validate(row)


@router.get("/diamond-instances/{instance_id}", response_model=DiamondInstanceRow)
async def get_diamond_instance(
    instance_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> DiamondInstanceRow:
    row = await diamond_service.get_instance(engine, instance_id)
    return DiamondInstanceRow.model_validate(row)


@router.get("/killchain-observations", response_model=KillchainObservationPage)
async def list_killchain_observations(
    subject_type: str | None = Query(default=None),
    subject_id: UUID | None = Query(default=None),
    stage: str | None = Query(default=None),
    observation_state: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> KillchainObservationPage:
    page = await diamond_service.list_observations(
        engine, subject_type=subject_type, subject_id=subject_id, stage_filter=stage,
        observation_state_filter=observation_state, limit=limit,
    )
    return KillchainObservationPage.model_validate(page)


@router.post(
    "/killchain-observations",
    response_model=KillchainObservationRow,
    status_code=status.HTTP_201_CREATED,
)
async def create_killchain_observation(
    body: KillchainObservationCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> KillchainObservationRow:
    row = await diamond_service.create_observation(
        engine,
        subject_type=body.subject_type, subject_id=body.subject_id, stage=body.stage,
        observation_state=body.observation_state, observability_note=body.observability_note,
        first_seen=body.first_seen, last_seen=body.last_seen, uncertainty=body.uncertainty,
        defensive_intervention=body.defensive_intervention, user_id=UUID(principal["user_id"]),
    )
    await _audit(
        engine, "killchain_observation.created", principal, "killchain_observation",
        str(row["id"]), request,
        {"stage": body.stage, "observation_state": body.observation_state},
    )
    return KillchainObservationRow.model_validate(row)
