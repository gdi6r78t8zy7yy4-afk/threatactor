"""Dashboard API (P5-04): widget registry reads, per-user layout persistence.

Layout writes are self-scoped settings — every authenticated role may save its own board;
there is no cross-user read or write path. CSRF enforced on the PUT after authentication so
unauthenticated callers get 401 before any token check.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.dashboard import LayoutPut, LayoutResponse, WidgetPage
from app.services import auth_service, dashboard_service

router = APIRouter(tags=["dashboard"])

_READERS = ("reader", "analyst", "admin")


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


@router.get("/widgets", response_model=WidgetPage)
async def list_widgets(
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> WidgetPage:
    return WidgetPage.model_validate(await dashboard_service.list_widgets(engine))


@router.get("/dashboard/layout", response_model=LayoutResponse)
async def get_layout(
    principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> LayoutResponse:
    body = await dashboard_service.get_layout(engine, principal["user_id"])
    return LayoutResponse.model_validate(body)


@router.put("/dashboard/layout", response_model=LayoutResponse)
async def put_layout(
    body: LayoutPut,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> LayoutResponse:
    result = await dashboard_service.put_layout(
        engine, principal["user_id"], [t.model_dump() for t in body.layout],
        body.expected_version,
    )
    await auth_service.audit(
        engine, "dashboard.layout.updated", actor_user_id=principal["user_id"],
        target_type="dashboard_layout", details={"version": result["version"]},
        request_id=_request_id(request),
    )
    return LayoutResponse.model_validate(result)
