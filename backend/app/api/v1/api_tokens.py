"""API-token management (P1-04): admin-issued scoped bearer tokens for API clients."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_current_principal, get_engine, require_csrf
from app.core.errors import PermissionDeniedError
from app.schemas.auth import ApiTokenCreate, ApiTokenCreated
from app.services import auth_service

router = APIRouter(
    prefix="/api-tokens",
    tags=["api-tokens"],
    dependencies=[Depends(get_current_principal), Depends(require_csrf)],
)


def _require_admin(principal: dict[str, Any]) -> None:
    if principal["role"] != "admin":
        raise PermissionDeniedError()


@router.post("", response_model=ApiTokenCreated, status_code=status.HTTP_201_CREATED)
async def create_api_token(
    body: ApiTokenCreate,
    request: Request,
    principal: dict[str, Any] = Depends(get_current_principal),
    engine: AsyncEngine = Depends(get_engine),
) -> ApiTokenCreated:
    _require_admin(principal)
    token_id, plaintext = await auth_service.issue_api_token(
        engine, body.name, body.scopes, principal["user_id"]
    )
    await auth_service.audit(
        engine, "api_token.created", actor_user_id=principal["user_id"],
        target_type="api_token", target_id=token_id, details={"name": body.name},
        request_id=request.scope.get("request_id"),
    )
    return ApiTokenCreated(id=token_id, name=body.name, scopes=body.scopes, token=plaintext)


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_api_token(
    token_id: str,
    request: Request,
    principal: dict[str, Any] = Depends(get_current_principal),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    _require_admin(principal)
    await auth_service.revoke_api_token(engine, token_id)
    await auth_service.audit(
        engine, "api_token.revoked", actor_user_id=principal["user_id"],
        target_type="api_token", target_id=token_id,
        request_id=request.scope.get("request_id"),
    )
