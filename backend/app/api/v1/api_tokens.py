"""API-token management (P1-04): admin-issued scoped bearer tokens for API clients."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.auth import ApiTokenCreate, ApiTokenCreated, ApiTokenRow
from app.services import auth_service

router = APIRouter(prefix="/api-tokens", tags=["api-tokens"])
# Authn/authz deps are per-route: state-changing routes additionally require CSRF; the safe GET
# must not (router-level dependencies would gate it too).


@router.post("", response_model=ApiTokenCreated, status_code=status.HTTP_201_CREATED)
async def create_api_token(
    body: ApiTokenCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles("admin")),
    engine: AsyncEngine = Depends(get_engine),
) -> ApiTokenCreated:
    require_csrf(request)  # after authn so unauthenticated callers get 401, not CSRF 403
    token_id, plaintext = await auth_service.issue_api_token(
        engine, body.name, body.scopes, principal["user_id"]
    )
    await auth_service.audit(
        engine, "api_token.created", actor_user_id=principal["user_id"],
        target_type="api_token", target_id=token_id, details={"name": body.name},
        request_id=request.scope.get("request_id"),
    )
    return ApiTokenCreated(id=token_id, name=body.name, scopes=body.scopes, token=plaintext)


@router.get("", response_model=list[ApiTokenRow], dependencies=[Depends(require_roles("admin"))])
async def list_api_tokens(
    engine: AsyncEngine = Depends(get_engine),
) -> list[ApiTokenRow]:
    rows = await auth_service.list_api_tokens(engine)
    return [ApiTokenRow(id=str(r["id"]), name=r["name"], scopes=list(r["scopes"])) for r in rows]


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_api_token(
    token_id: str,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles("admin")),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    require_csrf(request)  # after authn so unauthenticated callers get 401, not CSRF 403
    await auth_service.revoke_api_token(engine, token_id)
    await auth_service.audit(
        engine, "api_token.revoked", actor_user_id=principal["user_id"],
        target_type="api_token", target_id=token_id,
        request_id=request.scope.get("request_id"),
    )
