"""Actor management API (P2-03): CRUD, search, sub-resources, archive.

RBAC: readers read; analysts create/update sub-resources; only admins archive/restore.
State-changing routes require CSRF after authn (so unauthenticated callers get 401 first).
Mutations and denials are audited (denials centrally in `require_roles`).
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.actors import (
    ActorCreate,
    ActorDetail,
    ActorPage,
    ActorRow,
    ActorUpdate,
    AliasCreate,
    CapabilityCreate,
    ExternalIdCreate,
    MotivationCreate,
    TargetCreate,
)
from app.services import actor_service

router = APIRouter(prefix="/actors", tags=["actors"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


async def _audit(
    engine: AsyncEngine, action: str, principal: dict[str, Any], target_id: str,
    request: Request, details: dict[str, Any] | None = None,
) -> None:
    from app.services import auth_service

    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type="threat_actor",
        target_id=target_id, details=details, request_id=_request_id(request),
    )


# --------------------------------------------------------------------------- collection


@router.get("", response_model=ActorPage)
async def list_actors(
    q: str | None = Query(default=None, min_length=1, max_length=200),
    include_archived: bool = False,
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = None,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorPage:
    page = await actor_service.list_actors(
        engine, q=q, include_archived=include_archived, limit=limit, cursor=cursor
    )
    return ActorPage.model_validate(page)


@router.post("", response_model=ActorRow, status_code=status.HTTP_201_CREATED)
async def create_actor(
    body: ActorCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorRow:
    require_csrf(request)
    row = await actor_service.create_actor(engine, body.name, body.description)
    await _audit(engine, "actor.created", principal, str(row["id"]), request, {"name": body.name})
    return ActorRow.model_validate(row)


# --------------------------------------------------------------------------- detail / update


@router.get("/{actor_id}", response_model=ActorDetail)
async def get_actor(
    actor_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorDetail:
    detail = await actor_service.get_actor_detail(engine, actor_id)
    return ActorDetail.model_validate(detail)


@router.patch("/{actor_id}", response_model=ActorRow)
async def update_actor(
    actor_id: UUID,
    body: ActorUpdate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorRow:
    require_csrf(request)
    row = await actor_service.update_actor(
        engine, actor_id, name=body.name, description=body.description
    )
    await _audit(engine, "actor.updated", principal, str(actor_id), request, body.model_dump())
    return ActorRow.model_validate(row)


@router.post("/{actor_id}/archive", response_model=ActorRow)
async def archive_actor(
    actor_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles("admin")),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorRow:
    require_csrf(request)
    row = await actor_service.set_active(engine, actor_id, active=False)
    await _audit(engine, "actor.archived", principal, str(actor_id), request)
    return ActorRow.model_validate(row)


@router.post("/{actor_id}/restore", response_model=ActorRow)
async def restore_actor(
    actor_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles("admin")),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorRow:
    require_csrf(request)
    row = await actor_service.set_active(engine, actor_id, active=True)
    await _audit(engine, "actor.restored", principal, str(actor_id), request)
    return ActorRow.model_validate(row)


# --------------------------------------------------------------------------- sub-resources


@router.post("/{actor_id}/aliases", status_code=status.HTTP_201_CREATED)
async def add_alias(
    actor_id: UUID,
    body: AliasCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    require_csrf(request)
    row = await actor_service.add_sub_resource(
        engine, "aliases", actor_id, body.model_dump()
    )
    await _audit(
        engine, "actor.alias_added", principal, str(actor_id), request, {"alias": body.alias}
    )
    return row


@router.delete("/{actor_id}/aliases/{alias_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alias(
    actor_id: UUID,
    alias_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    require_csrf(request)
    await actor_service.delete_sub_resource(engine, "aliases", actor_id, alias_id)
    await _audit(
        engine, "actor.alias_removed", principal, str(actor_id), request,
        {"alias_id": str(alias_id)},
    )


@router.post("/{actor_id}/external-ids", status_code=status.HTTP_201_CREATED)
async def add_external_id(
    actor_id: UUID,
    body: ExternalIdCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    require_csrf(request)
    row = await actor_service.add_sub_resource(
        engine, "external_ids", actor_id, body.model_dump()
    )
    await _audit(
        engine, "actor.external_id_added", principal, str(actor_id), request,
        {"scheme": body.scheme, "value": body.value},
    )
    return row


@router.post("/{actor_id}/motivations", status_code=status.HTTP_201_CREATED)
async def add_motivation(
    actor_id: UUID,
    body: MotivationCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    require_csrf(request)
    row = await actor_service.add_sub_resource(
        engine, "motivations", actor_id, body.model_dump()
    )
    await _audit(
        engine, "actor.motivation_added", principal, str(actor_id), request,
        {"motivation": body.motivation},
    )
    return row


@router.post("/{actor_id}/targets", status_code=status.HTTP_201_CREATED)
async def add_target(
    actor_id: UUID,
    body: TargetCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    require_csrf(request)
    row = await actor_service.add_sub_resource(engine, "targets", actor_id, body.model_dump())
    await _audit(
        engine, "actor.target_added", principal, str(actor_id), request, {"value": body.value}
    )
    return row


@router.post("/{actor_id}/capabilities", status_code=status.HTTP_201_CREATED)
async def add_capability(
    actor_id: UUID,
    body: CapabilityCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> dict[str, Any]:
    require_csrf(request)
    row = await actor_service.add_sub_resource(
        engine, "capabilities", actor_id, body.model_dump()
    )
    await _audit(
        engine, "actor.capability_added", principal, str(actor_id), request, {"name": body.name}
    )
    return row
