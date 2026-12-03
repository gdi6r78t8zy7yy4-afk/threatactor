"""Shared API dependencies: state clients, principal resolution, CSRF gate (P1-04).

Principal resolution order mirrors ADR-009: an `Authorization: Bearer` header wins over
cookies. Bearer values prefixed `cti_` are opaque API tokens; anything else is a session JWT
(the same token the access cookie carries).
"""

from __future__ import annotations

from typing import Any

from arq.connections import ArqRedis
from fastapi import Depends, Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.config import Settings, get_settings
from app.core.errors import AuthenticationError, CsrfError, PermissionDeniedError
from app.services import auth_service

ACCESS_COOKIE = "access_token"
REFRESH_COOKIE = "refresh_token"
CSRF_COOKIE = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"


def get_engine(request: Request) -> AsyncEngine:
    return request.app.state.db_engine  # type: ignore[no-any-return]


def get_redis(request: Request) -> Redis:
    return request.app.state.redis  # type: ignore[no-any-return]


def get_queue(request: Request) -> ArqRedis:
    """arq enqueue client (KI-016). Execution is the worker's job — never inline."""
    return request.app.state.queue  # type: ignore[no-any-return]


def get_settings_dep() -> Settings:
    return get_settings()


async def get_current_principal(request: Request) -> dict[str, Any]:
    """Resolve the caller from bearer header or access cookie; 401 otherwise."""
    engine: AsyncEngine = request.app.state.db_engine
    settings = get_settings()

    authz = request.headers.get("Authorization", "")
    if authz.startswith("Bearer "):
        token = authz.removeprefix("Bearer ").strip()
        if token.startswith(auth_service.ACCESS_TOKEN_PREFIX):
            return await auth_service.authenticate_api_token(engine, token)
        claims = auth_service.decode_access_token(token, settings)
        return _principal_from_claims(claims, "session")

    cookie = request.cookies.get(ACCESS_COOKIE)
    if cookie:
        claims = auth_service.decode_access_token(cookie, settings)
        return _principal_from_claims(claims, "cookie")

    raise AuthenticationError()


def _principal_from_claims(claims: dict[str, Any], method: str) -> dict[str, Any]:
    return {
        "auth_method": method,
        "user_id": claims["sub"],
        "email": claims.get("email", ""),
        "role": claims["role"],
        "clearance_tlp": claims["clearance_tlp"],
        "scopes": None,  # session principals carry role-based rights only
    }


async def require_admin(principal: dict[str, Any]) -> None:
    if principal["role"] != "admin":
        from app.core.errors import PermissionDeniedError

        raise PermissionDeniedError()


def require_csrf(request: Request) -> None:
    """Double-submit CSRF check for cookie-authenticated state-changing requests.

    Bearer callers (API clients, curl) carry no cookies → exempt. Cookie callers must send the
    csrf_token cookie value in X-CSRF-Token; SameSite=Strict is the first line of defence, this
    is the second.
    """
    if request.headers.get("Authorization", "").startswith("Bearer "):
        return
    cookie = request.cookies.get(CSRF_COOKIE)
    header = request.headers.get(CSRF_HEADER)
    if not header:
        raise CsrfError("Missing X-CSRF-Token header.")
    if not cookie or not secrets_equal(cookie, header):
        from app.core.errors import PermissionDeniedError

        raise PermissionDeniedError("CSRF token mismatch.")


def secrets_equal(a: str, b: str) -> bool:
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


def require_roles(*roles: str):  # type: ignore[no-untyped-def]
    """Route dependency factory: principal must hold one of `roles`.

    Denials are audited at the authorisation layer (criterion 5 — denied attempts logged with
    actor, action, target, request id) before PermissionDeniedError propagates.
    """

    async def _dep(
        request: Request,
        principal: dict[str, Any] = Depends(get_current_principal),
    ) -> dict[str, Any]:
        if principal["role"] not in roles:
            engine: AsyncEngine = request.app.state.db_engine
            await auth_service.audit(
                engine, "authz.denied", actor_user_id=principal["user_id"],
                target_type=request.method, target_id=str(request.url.path),
                details={"required_roles": list(roles)},
                request_id=request.scope.get("request_id"),
            )
            raise PermissionDeniedError()
        return principal

    return _dep
