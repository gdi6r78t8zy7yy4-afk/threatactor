"""Service-tier unit tests for auth_service (P1-07 coverage floor: services/ ≥85%).

Existing API-level suites seed via subprocesses, so several service functions never execute
in-process. These drive the real service layer against a throwaway migrated database — no
stubs, no mocks. Synthetic data only.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import AsyncIterator, Iterator

import jwt
import pytest
from db_utils import dsn, fresh_database  # noqa: E402 — flat import per tests/ convention (no __init__.py)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.core.config import get_settings
from app.core.errors import AuthenticationError, NotFoundError
from app.services import auth_service

pytestmark = pytest.mark.integration

DB = "svcunit_test"


@pytest.fixture(scope="module")
def svc_db() -> Iterator[str]:
    yield from fresh_database(DB)


@pytest.fixture
async def engine(svc_db: str) -> AsyncIterator[AsyncEngine]:
    eng = create_async_engine(dsn(svc_db))
    try:
        yield eng
    finally:
        await eng.dispose()


def test_hash_password_roundtrip_and_failures() -> None:
    h = auth_service.hash_password("Str0ng-Passw0rd!")  # covers hash_password itself
    assert h.startswith("$argon2")
    assert auth_service.verify_password(h, "Str0ng-Passw0rd!") is True
    assert auth_service.verify_password(h, "wrong-password-1") is False
    # Not argon2 at all → InvalidHashError swallowed to False (never raises upward).
    assert auth_service.verify_password("not-a-hash", "whatever-1") is False


async def test_create_user_and_get_by_email(engine: AsyncEngine) -> None:
    uid = await auth_service.create_user(
        engine, "SvcUnit@Acme.Example", "S3cret-Pass!", role="reader", clearance="CLEAR"
    )
    assert uid
    row = await auth_service.get_user_by_email(engine, "svcunit@acme.example")  # case-insensitive
    assert row is not None and str(row["id"]) == uid and row["role"] == "reader"
    assert await auth_service.get_user_by_email(engine, "nobody@acme.example") is None


def test_decode_access_token_rejects_non_access_type() -> None:
    settings = get_settings()
    now = dt.datetime.now(dt.UTC)
    forged = jwt.encode(
        {
            "sub": "x", "iss": auth_service.ISSUER, "aud": auth_service.AUDIENCE,
            "type": "refresh",  # refresh token must never authenticate as access
            "iat": now, "exp": now + dt.timedelta(seconds=60),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        auth_service.decode_access_token(forged, settings)

    # Sanity: a genuine access token still decodes.
    user = {"id": "u1", "email": "a@b.c", "role": "reader", "clearance_tlp": "CLEAR"}
    tok, _ttl = auth_service.mint_access_token(user, settings)
    assert auth_service.decode_access_token(tok, settings)["sub"] == "u1"


async def test_refresh_family_lifecycle(engine: AsyncEngine) -> None:
    uid = await auth_service.create_user(
        engine, "fam@acme.example", "Fam-Pass123!", role="analyst", clearance="AMBER"
    )
    settings = get_settings()

    # Happy rotation: old token stops working, new one carries the family forward.
    t0 = await auth_service.create_refresh_family(engine, uid, settings)
    got_uid, t1 = await auth_service.rotate_refresh_token(engine, t0, settings)
    assert got_uid == uid and t1 != t0

    # Replaying the rotated-out token is reuse → AuthenticationError (lineage killed + audited).
    with pytest.raises(AuthenticationError):
        await auth_service.rotate_refresh_token(engine, t0, settings)

    # Explicit revoke of a live family, then rotation from it must fail.
    t2 = await auth_service.create_refresh_family(engine, uid, settings)
    await auth_service.revoke_refresh_token(engine, t2)
    with pytest.raises(AuthenticationError):
        await auth_service.rotate_refresh_token(engine, t2, settings)

    # Unknown token: revoke is idempotent no-op; rotate raises.
    await auth_service.revoke_refresh_token(engine, "no-such-token")
    with pytest.raises(AuthenticationError):
        await auth_service.rotate_refresh_token(engine, "no-such-token", settings)


async def test_api_token_service_lifecycle(engine: AsyncEngine) -> None:
    uid = await auth_service.create_user(
        engine, "tok@acme.example", "Tok-Pass123!", role="admin", clearance="GREEN"
    )

    token_id, plaintext = await auth_service.issue_api_token(
        engine, "svc-unit", ["ingest:read", "entities:write"], uid
    )
    assert plaintext.startswith(auth_service.ACCESS_TOKEN_PREFIX)

    rows = await auth_service.list_api_tokens(engine)
    mine = [r for r in rows if str(r["id"]) == token_id]  # raw UUIDs; routes stringify
    assert len(mine) == 1 and set(mine[0]) == {"id", "name", "scopes"}  # never hash columns

    principal = await auth_service.authenticate_api_token(engine, plaintext)
    assert principal["role"] == "admin" and principal["token_id"] == token_id
    assert set(principal["scopes"]) == {"ingest:read", "entities:write"}

    with pytest.raises(AuthenticationError):
        await auth_service.authenticate_api_token(engine, plaintext + "x")

    await auth_service.revoke_api_token(engine, token_id)
    with pytest.raises(NotFoundError):  # second revoke — already gone
        await auth_service.revoke_api_token(engine, token_id)
    with pytest.raises(AuthenticationError):  # revoked token cannot authenticate
        await auth_service.authenticate_api_token(engine, plaintext)

    assert [r for r in await auth_service.list_api_tokens(engine) if str(r["id"]) == token_id] == []


async def test_audit_minimal_optional_args(engine: AsyncEngine) -> None:
    """audit() with only action set — every optional column NULL (branch coverage)."""
    await auth_service.audit(engine, "svc_unit.probe")
    async with engine.connect() as conn:
        row = await conn.execute(
            text("SELECT actor_user_id, details FROM audit_log WHERE action = 'svc_unit.probe'")
        )
        r = row.first()
    assert r is not None and r[0] is None
