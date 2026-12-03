"""Auth endpoints (P1-04, ADR-009): login/refresh/logout/me for browser sessions.

Cookie contract — access_token & refresh_token HttpOnly SameSite=Strict; csrf_token readable by
the SPA (double-submit). Login failures are deliberately identical (no user enumeration) and
rate-limited per email in Redis so the limit is shared across workers.
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import (
    ACCESS_COOKIE,
    CSRF_COOKIE,
    REFRESH_COOKIE,
    get_current_principal,
    get_engine,
    get_redis,
    get_settings_dep,
    require_csrf,
)
from app.core.config import Settings
from app.core.errors import AuthenticationError, RateLimitedError
from app.schemas.auth import LoginRequest, MeResponse
from app.services import auth_service

logger = logging.getLogger("app.auth")
router = APIRouter(prefix="/auth", tags=["auth"])

LOGIN_FAILURE_MESSAGE = "Invalid email or password."


def _set_session_cookies(
    response: Response,
    *,
    access: str,
    access_ttl: int,
    refresh: str | None,
    csrf: str | None,
    settings: Settings,
) -> None:
    secure = settings.environment == "production"
    response.set_cookie(
        ACCESS_COOKIE, access, max_age=access_ttl, httponly=True,
        samesite="strict", secure=secure, path="/",
    )
    if refresh is not None:
        response.set_cookie(
            REFRESH_COOKIE, refresh, max_age=settings.refresh_token_ttl_days * 86400,
            httponly=True, samesite="strict", secure=secure, path="/",
        )
    if csrf is not None:
        # Deliberately NOT HttpOnly — the SPA reads it and echoes it in X-CSRF-Token.
        response.set_cookie(
            CSRF_COOKIE, csrf, max_age=settings.refresh_token_ttl_days * 86400, httponly=False,
            samesite="strict", secure=secure, path="/",
        )


def _clear_session_cookies(response: Response) -> None:
    for name in (ACCESS_COOKIE, REFRESH_COOKIE, CSRF_COOKIE):
        response.delete_cookie(name, path="/")


async def _enforce_login_rate_limit(redis: Redis, email: str, settings: Settings) -> None:
    key = f"login:rl:{email.lower()}"
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, settings.login_rate_limit_window_seconds)
    if count > settings.login_rate_limit_attempts:
        raise RateLimitedError()


def _refresh_rl_key(request: Request, settings: Settings) -> str:
    """Rate-limit bucket for /auth/refresh (KI-007).

    Default (trusted_proxy_hops=0): socket IP — XFF is client-supplied and must never mint a
    fresh bucket. With N hops trusted: key on the Nth-from-right XFF entry, but ONLY after the
    whole chain parses as IPs; anything malformed falls back to the socket IP (fail closed).
    """
    if settings.trusted_proxy_hops > 0:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parts = [p.strip() for p in xff.split(",")]
            if len(parts) >= settings.trusted_proxy_hops and all(
                _is_ip_literal(p) for p in parts
            ):
                return f"refresh:rl:{parts[-settings.trusted_proxy_hops]}"
    ip = request.client.host if request.client else "unknown"
    return f"refresh:rl:{ip}"


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


async def _enforce_refresh_rate_limit(request: Request, redis: Redis, settings: Settings) -> None:
    """Refresh tokens are high-entropy, but repeated invalid presentations are a theft signal —
    limit per client IP (criterion 8: auth endpoints plural)."""
    key = _refresh_rl_key(request, settings)
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, settings.login_rate_limit_window_seconds)
    if count > settings.login_rate_limit_attempts:
        raise RateLimitedError()


@router.post("/login", response_model=MeResponse)
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    engine: AsyncEngine = Depends(get_engine),
    redis: Redis = Depends(get_redis),
    settings: Settings = Depends(get_settings_dep),
) -> MeResponse:
    await _enforce_login_rate_limit(redis, body.email, settings)

    user = await auth_service.get_user_by_email(engine, body.email)
    ok = (
        user is not None
        and user["is_active"]
        and auth_service.verify_password(user["password_hash"], body.password)
    )
    if user is None or not ok:
        await auth_service.audit(
            engine, "auth.login_failed", request_id=request.scope.get("request_id")
        )
        raise AuthenticationError(LOGIN_FAILURE_MESSAGE)

    await redis.delete(f"login:rl:{body.email.lower()}")
    access, ttl = auth_service.mint_access_token(user, settings)
    refresh = await auth_service.create_refresh_family(engine, str(user["id"]), settings)
    csrf = secrets.token_hex(16)
    _set_session_cookies(
        response, access=access, access_ttl=ttl, refresh=refresh, csrf=csrf, settings=settings
    )
    await auth_service.audit(
        engine, "auth.login_success", actor_user_id=str(user["id"]),
        request_id=request.scope.get("request_id"),
    )
    return MeResponse(
        auth_method="cookie", user_id=str(user["id"]), email=user["email"], role=user["role"],
        clearance_tlp=user["clearance_tlp"],
    )


@router.post("/refresh", response_model=MeResponse)
async def refresh(
    request: Request,
    response: Response,
    engine: AsyncEngine = Depends(get_engine),
    redis: Redis = Depends(get_redis),
    settings: Settings = Depends(get_settings_dep),
) -> MeResponse:
    await _enforce_refresh_rate_limit(request, redis, settings)

    presented = request.cookies.get(REFRESH_COOKIE)
    if not presented:
        raise AuthenticationError("Missing refresh token.")

    user_id, new_refresh = await auth_service.rotate_refresh_token(engine, presented, settings)
    from sqlalchemy import text

    async with engine.connect() as conn:  # fresh role/clearance for the access JWT
        row = (await conn.execute(
            text(
                "SELECT id, email, password_hash, role, clearance_tlp, is_active FROM users"
                " WHERE id = CAST(:id AS uuid)"
            ),
            {"id": user_id},
        )).mappings().first()
    if row is None or not row["is_active"]:
        raise AuthenticationError("Invalid refresh token.")

    access, ttl = auth_service.mint_access_token(dict(row), settings)
    await redis.delete(_refresh_rl_key(request, settings))  # rotation resets THIS client's counter
    _set_session_cookies(
        response, access=access, access_ttl=ttl, refresh=new_refresh, csrf=None, settings=settings
    )
    await auth_service.audit(
        engine, "auth.refresh_rotated", actor_user_id=user_id,
        request_id=request.scope.get("request_id"),
    )
    return MeResponse(
        auth_method="cookie", user_id=str(row["id"]), email=row["email"], role=row["role"],
        clearance_tlp=row["clearance_tlp"],
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    principal: dict[str, Any] = Depends(get_current_principal),
    engine: AsyncEngine = Depends(get_engine),
) -> None:
    require_csrf(request)  # after principal resolution so unauthenticated callers get 401
    presented = request.cookies.get(REFRESH_COOKIE)
    if presented:
        await auth_service.revoke_refresh_token(engine, presented)
    _clear_session_cookies(response)
    await auth_service.audit(
        engine, "auth.logout", actor_user_id=principal["user_id"],
        request_id=request.scope.get("request_id"),
    )


@router.get("/me", response_model=MeResponse)
async def me(principal: dict[str, Any] = Depends(get_current_principal)) -> MeResponse:
    return MeResponse(
        auth_method=principal["auth_method"], user_id=principal["user_id"],
        email=principal["email"], role=principal["role"],
        clearance_tlp=principal["clearance_tlp"],
    )
