"""P8-02 (KI-006): users.updated_at auto-maintained by a DB trigger.

No app code ever issued UPDATE users, so updated_at was frozen at insert time. Fix is a
BEFORE UPDATE trigger that bumps updated_at = now() only when the statement did NOT set it
explicitly — explicit values stay authoritative (backfill/migration discipline).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from db_utils import fresh_database, pg_params

pytestmark = pytest.mark.integration

DB = "threatactors_p802_uat"


@pytest.fixture(scope="module")
def uat_db() -> Iterator[str]:
    yield from fresh_database(DB)


async def _sql(db: str, stmt: str):  # type: ignore[no-untyped-def]
    import asyncpg

    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return await conn.fetch(stmt)
    finally:
        await conn.close()


async def _insert_user(db: str, email: str) -> None:
    # Explicit old updated_at on INSERT — the trigger is UPDATE-only, so this seeds a stale row.
    await _sql(
        db,
        f"INSERT INTO users (email, password_hash, updated_at) VALUES ('{email}', 'x',"
        " '2020-01-01T00:00:00Z')",
    )


async def test_plain_update_bumps_updated_at(uat_db: str) -> None:
    await _insert_user(uat_db, "p802-bump@acme.example")
    await _sql(
        uat_db,
        "UPDATE users SET role = 'analyst' WHERE email = 'p802-bump@acme.example'",
    )
    rows = await _sql(
        uat_db,
        "SELECT updated_at > '2025-01-01T00:00:00Z' AS bumped FROM users"
        " WHERE email = 'p802-bump@acme.example'",
    )
    assert rows[0]["bumped"], "plain UPDATE left updated_at stale — trigger missing/not firing"


async def test_explicit_updated_at_is_respected(uat_db: str) -> None:
    await _insert_user(uat_db, "p802-explicit@acme.example")
    # Backfill-style statement sets updated_at itself; the trigger must NOT overwrite it.
    await _sql(
        uat_db,
        "UPDATE users SET clearance_tlp = 'AMBER', updated_at = '2021-06-01T00:00:00Z'"
        " WHERE email = 'p802-explicit@acme.example'",
    )
    rows = await _sql(
        uat_db,
        "SELECT updated_at FROM users WHERE email = 'p802-explicit@acme.example'",
    )
    assert rows[0]["updated_at"].isoformat().startswith("2021-06-01")


async def test_noop_update_still_bumps(uat_db: str) -> None:
    await _insert_user(uat_db, "p802-noop@acme.example")
    await _sql(
        uat_db,
        "UPDATE users SET role = role WHERE email = 'p802-noop@acme.example'",
    )
    rows = await _sql(
        uat_db,
        "SELECT updated_at > '2025-01-01T00:00:00Z' AS bumped FROM users"
        " WHERE email = 'p802-noop@acme.example'",
    )
    assert rows[0]["bumped"]


async def test_single_trigger_on_users(uat_db: str) -> None:
    """Pin the migration artefact — exactly one BEFORE UPDATE trigger, no duplicates."""
    rows = await _sql(
        uat_db,
        "SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid"
        " WHERE c.relname = 'users' AND NOT t.tgisinternal",
    )
    assert len(rows) == 1
