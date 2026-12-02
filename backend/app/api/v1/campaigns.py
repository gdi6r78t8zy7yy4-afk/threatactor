"""Campaign API (P4-02): operations CRUD + actor membership.

Reads open to every role; writes are analyst/admin, CSRF-guarded and audited. There is no
DELETE on campaigns themselves — archiving via PATCH is_active=false preserves history.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.analytics import CampaignTimelinePage
from app.schemas.campaigns import (
    ActorLink,
    CampaignCreate,
    CampaignDetail,
    CampaignPage,
    CampaignRow,
    CampaignUpdate,
    LinkCreate,
)
from app.services import analytics_service, auth_service, campaign_service

router = APIRouter(prefix="/campaigns", tags=["campaigns"])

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
        engine, action, actor_user_id=principal["user_id"], target_type="campaign",
        target_id=target_id, details=details, request_id=_request_id(request),
    )


@router.get("", response_model=CampaignPage)
async def list_campaigns(
    limit: int = Query(default=100, ge=1, le=500),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> CampaignPage:
    page = await campaign_service.list_campaigns(engine, limit)
    return CampaignPage.model_validate(page)


@router.post("", response_model=CampaignRow, status_code=status.HTTP_201_CREATED)
async def create_campaign(
    body: CampaignCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> CampaignRow:
    row = await campaign_service.create(
        engine, body.name, body.description, UUID(principal["user_id"])
    )
    await _audit(engine, "campaign.created", principal, str(row["id"]), request,
                 {"name": body.name})
    return CampaignRow.model_validate(row)


@router.get("/timeline", response_model=CampaignTimelinePage)
async def get_campaign_timeline(
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> CampaignTimelinePage:
    page = await analytics_service.campaign_timeline(engine)
    return CampaignTimelinePage.model_validate(page)


@router.get("/{campaign_id}", response_model=CampaignDetail)
async def get_campaign(
    campaign_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> CampaignDetail:
    detail = await campaign_service.get_detail(engine, campaign_id)
    return CampaignDetail.model_validate(detail)


@router.patch("/{campaign_id}", response_model=CampaignRow)
async def update_campaign(
    campaign_id: UUID,
    body: CampaignUpdate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> CampaignRow:
    row = await campaign_service.update(
        engine, campaign_id, body.name, body.description, body.is_active
    )
    await _audit(engine, "campaign.updated", principal, str(campaign_id), request,
                 body.model_dump(exclude_none=True))
    return CampaignRow.model_validate(row)


@router.post(
    "/{campaign_id}/actors", response_model=ActorLink, status_code=status.HTTP_201_CREATED
)
async def link_actor(
    campaign_id: UUID,
    body: LinkCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> ActorLink:
    row = await campaign_service.link_actor(
        engine, campaign_id, body.actor_id, body.note, UUID(principal["user_id"])
    )
    await _audit(engine, "campaign.actor_linked", principal, str(campaign_id), request,
                 {"actor_id": str(body.actor_id)})
    return ActorLink.model_validate(row)


@router.delete(
    "/{campaign_id}/actors/{actor_id}", status_code=status.HTTP_204_NO_CONTENT
)
async def unlink_actor(
    campaign_id: UUID,
    actor_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    await campaign_service.unlink_actor(engine, campaign_id, actor_id)
    await _audit(engine, "campaign.actor_unlinked", principal, str(campaign_id), request,
                 {"actor_id": str(actor_id)})
