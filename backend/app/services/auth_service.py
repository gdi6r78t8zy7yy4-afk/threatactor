"""Auth domain service (P1-04, ADR-009).

Two credential surfaces:
* Browser sessions — short-lived HS256 JWT access token in an HttpOnly cookie + rotating
  refresh-token families. Replaying a rotated-out token revokes the whole family lineage.
* API clients — opaque `cti_` bearer tokens, hashed at rest (sha256), scoped, revocable.

All SQL is parameterised Core text() (secure-development). Passwords use argon2id defaults.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import uuid
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.config import Settings
from app.core.errors import AuthenticationError, NotFoundError

ISSUER = "cti-api"
AUDIENCE = "cti"
ACCESS_TOKEN_PREFIX = "cti_"  # nosec B105 — bearer-token discriminator, not a credential

_ph = PasswordHasher()  # argon2id defaults (time=3, memory=64MiB, parallelism=4)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --------------------------------------------------------------------------- users


async def create_user(
    engine: AsyncEngine, email: str, password: str, *, role: str = "analyst",
    clearance: str = "CLEAR",
) -> str:
    async with engine.begin() as conn:
        row = await conn.execute(
            text(
                "INSERT INTO users (email, password_hash, role, clearance_tlp)"
                " VALUES (:email, :hash, :role, :clearance) RETURNING id"
            ),
            {"email": email.lower(), "hash": hash_password(password), "role": role,
             "clearance": clearance},
        )
        return str(row.scalar_one())


async def get_user_by_email(engine: AsyncEngine, email: str) -> dict[str, Any] | None:
    async with engine.connect() as conn:
        row = await conn.execute(
            text(
                "SELECT id, email, password_hash, role, clearance_tlp, is_active"
                " FROM users WHERE email = :email"
            ),
            {"email": email.lower()},
        )
        r = row.mappings().first()
        return dict(r) if r else None


# --------------------------------------------------------------------------- access JWTs


def mint_access_token(user: dict[str, Any], settings: Settings) -> tuple[str, int]:
    now = dt.datetime.now(dt.UTC)
    ttl = settings.access_token_ttl_seconds
    claims = {
        "sub": str(user["id"]),
        "email": user["email"],
        "role": user["role"],
        "clearance_tlp": user["clearance_tlp"],
        "jti": uuid.uuid4().hex,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "type": "access",
        "iat": now,
        "exp": now + dt.timedelta(seconds=ttl),
    }
    token = jwt.encode(claims, settings.jwt_secret, algorithm="HS256")
    return token, ttl


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    try:
        claims = jwt.decode(
            token, settings.jwt_secret, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE
        )
    except jwt.PyJWTError as exc:  # expired/signature/claims — never leak detail to clients
        raise AuthenticationError("Invalid or expired access token.") from exc
    if claims.get("type") != "access":
        raise AuthenticationError("Invalid token type.")
    return claims


# --------------------------------------------------------------------------- refresh families


async def create_refresh_family(engine: AsyncEngine, user_id: str, settings: Settings) -> str:
    """Mint a brand-new family; returns the plaintext refresh token."""
    token = secrets.token_urlsafe(32)
    expires = dt.datetime.now(dt.UTC) + dt.timedelta(days=settings.refresh_token_ttl_days)
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO refresh_token_families (user_id, current_token_hash, expires_at)"
                " VALUES (:uid, :hash, :exp)"
            ),
            {"uid": user_id, "hash": hash_token(token), "exp": expires},
        )
    return token


_REVOKE_LINEAGE = text(
    """
    WITH RECURSIVE up(id, rotated_from) AS (
        SELECT id, rotated_from FROM refresh_token_families WHERE id = :fid
        UNION
        SELECT f.id, f.rotated_from FROM refresh_token_families f
        JOIN up ON f.id = up.rotated_from
    ), down(id) AS (
        SELECT :fid
        UNION
        SELECT f.id FROM refresh_token_families f JOIN down d ON f.rotated_from = d.id
    )
    UPDATE refresh_token_families SET revoked_at = now()
    WHERE id IN (SELECT id FROM up UNION SELECT id FROM down) AND revoked_at IS NULL
    """
)


async def rotate_refresh_token(
    engine: AsyncEngine, presented: str, settings: Settings
) -> tuple[str, str]:
    """Validate + rotate a refresh token. Returns (user_id, new_plaintext).

    Raises AuthenticationError on unknown/expired tokens; on replay of a rotated-out token the
    entire family lineage is revoked before failing (ADR-009 reuse detection).
    """
    h = hash_token(presented)
    async with engine.connect() as conn:
        row = await conn.execute(
            text(
                "SELECT id, user_id, revoked_at, expires_at FROM refresh_token_families"
                " WHERE current_token_hash = :h"
            ),
            {"h": h},
        )
        fam = row.mappings().first()

    if fam is None:
        raise AuthenticationError("Invalid refresh token.")
    if fam["revoked_at"] is not None or fam["expires_at"] < dt.datetime.now(dt.UTC):
        # Known token presented after rotation/expiry → treat as reuse: kill the lineage.
        # Committed in its own transaction BEFORE raising — an exception inside engine.begin()
        # would roll the revocation back (found by test_refresh_rotation_and_replay...).
        async with engine.begin() as conn:
            await conn.execute(_REVOKE_LINEAGE, {"fid": fam["id"]})
        # Audited separately so analysts can trace token-theft attempts (criterion 10).
        await audit(
            engine, "auth.refresh_reuse_detected", actor_user_id=str(fam["user_id"]),
            target_type="refresh_token_family", target_id=str(fam["id"]),
        )
        raise AuthenticationError("Invalid refresh token.")

    new_token = secrets.token_urlsafe(32)
    expires = dt.datetime.now(dt.UTC) + dt.timedelta(days=settings.refresh_token_ttl_days)
    async with engine.begin() as conn:
        await conn.execute(
            text("UPDATE refresh_token_families SET revoked_at = now() WHERE id = :fid"),
            {"fid": fam["id"]},
        )
        await conn.execute(
            text(
                "INSERT INTO refresh_token_families"
                " (user_id, current_token_hash, rotated_from, expires_at)"
                " VALUES (:uid, :hash, :from_id, :exp)"
            ),
            {"uid": str(fam["user_id"]), "hash": hash_token(new_token), "from_id": fam["id"],
             "exp": expires},
        )
    return str(fam["user_id"]), new_token


async def revoke_refresh_token(engine: AsyncEngine, presented: str) -> None:
    """Logout: revoke the family of a presented refresh token (best-effort, idempotent)."""
    h = hash_token(presented)
    async with engine.begin() as conn:
        row = await conn.execute(
            text("SELECT id FROM refresh_token_families WHERE current_token_hash = :h"), {"h": h}
        )
        fam = row.first()
        if fam is not None:
            await conn.execute(_REVOKE_LINEAGE, {"fid": fam[0]})


# --------------------------------------------------------------------------- API tokens


async def issue_api_token(
    engine: AsyncEngine, name: str, scopes: list[str], created_by: str
) -> tuple[str, str]:
    """Returns (id, plaintext). Plaintext is shown exactly once; only its hash is stored."""
    plaintext = ACCESS_TOKEN_PREFIX + secrets.token_urlsafe(32)
    async with engine.begin() as conn:
        row = await conn.execute(
            text(
                "INSERT INTO api_tokens (name, token_hash, scopes, created_by)"
                " VALUES (:name, :hash, CAST(:scopes AS text[]), :by) RETURNING id"
            ),
            {"name": name, "hash": hash_token(plaintext), "scopes": scopes, "by": created_by},
        )
        return str(row.scalar_one()), plaintext


async def list_api_tokens(engine: AsyncEngine) -> list[dict[str, Any]]:
    """Active API tokens for admin listing. NEVER selects token_hash — the list view must not
    expose secret material (P1-06 test asserts no hash/plaintext on the wire)."""
    async with engine.connect() as conn:
        rows = await conn.execute(
            text(
                "SELECT id, name, scopes FROM api_tokens WHERE revoked_at IS NULL"
                " ORDER BY created_at DESC"
            )
        )
        return [dict(r) for r in rows.mappings()]


async def authenticate_api_token(engine: AsyncEngine, token: str) -> dict[str, Any]:
    async with engine.connect() as conn:
        row = await conn.execute(
            text(
                "SELECT t.id AS token_id, t.scopes, u.id, u.email, u.role, u.clearance_tlp,"
                " t.expires_at, t.revoked_at, u.is_active"
                " FROM api_tokens t JOIN users u ON u.id = t.created_by"
                " WHERE t.token_hash = :h"
            ),
            {"h": hash_token(token)},
        )
        r = row.mappings().first()
    if r is None or r["revoked_at"] is not None or not r["is_active"]:
        raise AuthenticationError("Invalid API token.")
    if r["expires_at"] is not None and r["expires_at"] < dt.datetime.now(dt.UTC):
        raise AuthenticationError("API token expired.")
    return {
        "auth_method": "bearer",
        "user_id": str(r["id"]),
        "email": r["email"],
        "role": r["role"],
        "clearance_tlp": r["clearance_tlp"],
        "scopes": list(r["scopes"] or []),
        "token_id": str(r["token_id"]),
    }


async def revoke_api_token(engine: AsyncEngine, token_id: str) -> None:
    async with engine.begin() as conn:
        result = await conn.execute(
            text("UPDATE api_tokens SET revoked_at = now() WHERE id = CAST(:id AS uuid)"
                 " AND revoked_at IS NULL"),
            {"id": token_id},
        )
        if result.rowcount == 0:
            raise NotFoundError("API token not found or already revoked.")


# --------------------------------------------------------------------------- audit


async def audit(
    engine: AsyncEngine, action: str, *, actor_user_id: str | None = None,
    target_type: str | None = None, target_id: str | None = None,
    details: dict[str, Any] | None = None, request_id: str | None = None,
) -> None:
    import json

    async with engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO audit_log (action, actor_user_id, target_type, target_id,"
                " details, request_id) VALUES (:action, CAST(:actor AS uuid), :ttype,"
                " :tid, CAST(:details AS jsonb), :rid)"
            ),
            {"action": action, "actor": actor_user_id, "ttype": target_type, "tid": target_id,
             "details": json.dumps(details or {}), "rid": request_id},
        )
