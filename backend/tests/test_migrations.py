"""Migration contract (P1-03): alembic workflow against real Postgres.

Requires the compose postgres reachable at 127.0.0.1:$POSTGRES_PORT with credentials from the
repo-root .env (TEST_STRATEGY: integration tier runs against real services). Uses a dedicated
throwaway database so dev/test data is never touched.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest

pytestmark = pytest.mark.integration


BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
TEST_DB = "threatactors_mig_test"


def _env_file_value(name: str) -> str:
    for line in (REPO_ROOT / ".env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise KeyError(f"{name} missing from repo-root .env")


def _pg_params(db: str) -> dict[str, object]:
    return {
        "user": _env_file_value("POSTGRES_USER"),
        "password": _env_file_value("POSTGRES_PASSWORD"),
        "host": "127.0.0.1",
        "port": int(_env_file_value("POSTGRES_PORT")),
        "database": db,
    }


def _dsn(db: str) -> str:
    p = _pg_params(db)
    return f"postgresql+asyncpg://{p['user']}:{p['password']}@{p['host']}:{p['port']}/{db}"


def _sql(db: str, *stmts: str) -> object:
    """Run statements sequentially on ONE connection (multi-statement semantics)."""

    async def run() -> object:
        conn = await asyncpg.connect(**_pg_params(db))  # type: ignore[arg-type]
        try:
            result: object = None
            for stmt in stmts:
                result = await conn.fetch(stmt)
            return result
        finally:
            await conn.close()

    return asyncio.run(run())


def _alembic(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = _dsn(TEST_DB)
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.fixture(scope="module")
def mig_db() -> Iterator[str]:
    """Fresh empty database for the module; dropped afterwards."""

    async def create() -> None:
        conn = await asyncpg.connect(**_pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE datname='{TEST_DB}' AND pid <> pg_backend_pid()"
            )
            await conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB}")
            await conn.execute(f"CREATE DATABASE {TEST_DB}")
        finally:
            await conn.close()

    async def drop() -> None:
        conn = await asyncpg.connect(**_pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB}")
        finally:
            await conn.close()

    asyncio.run(create())
    yield TEST_DB
    asyncio.run(drop())


def test_upgrade_head_exits_zero_and_current_is_head(mig_db: str) -> None:
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, f"upgrade failed:\n{up.stderr}"
    cur = _alembic("current")
    assert cur.returncode == 0 and "head" in cur.stdout + cur.stderr


def test_downgrade_base_then_upgrade_roundtrip(mig_db: str) -> None:
    down = _alembic("downgrade", "base")
    assert down.returncode == 0, f"downgrade failed:\n{down.stderr}"
    tables = _sql(TEST_DB, "SELECT tablename FROM pg_tables WHERE schemaname='public'")
    assert not any(
        r["tablename"] in {"users", "api_tokens", "refresh_token_families", "audit_log"}
        for r in tables  # type: ignore[index]
    )
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, f"re-upgrade failed:\n{up.stderr}"


VALID_ENUMS: dict[str, tuple[str, list[str]]] = {
    "tier_confidence": ("suspected", ["confirmed", "assessed", "suspected"]),
    "attribution_level": (
        "unknown",
        ["identified", "assessed", "suspected", "unknown"],
    ),
    "ic_confidence": (
        "probable",
        ["confirmed", "almost_certain", "highly_likely", "probable", "possibly", "unlikely"],
    ),
    "motivation_status": ("unknown", ["confirmed", "assessed", "unknown"]),
}


@pytest.mark.parametrize("type_name", list(VALID_ENUMS))
def test_controlled_vocabularies_enforced_at_db_level(mig_db: str, type_name: str) -> None:
    _valid, all_valid = VALID_ENUMS[type_name]
    stmts = [f"DROP TABLE IF EXISTS probe_{type_name}"]
    stmts.append(f"CREATE TABLE probe_{type_name}(v {type_name})")
    stmts.extend(f"INSERT INTO probe_{type_name} VALUES ('{v}')" for v in all_valid)
    _sql(TEST_DB, *stmts)
    with pytest.raises(asyncpg.PostgresError):
        _sql(TEST_DB, f"INSERT INTO probe_{type_name} VALUES ('definitely-not-valid')")


@pytest.mark.parametrize(
    ("column", "bad_value"),
    [("role", "'wizard'"), ("clearance_tlp", "'PINK'")],
)
def test_user_role_and_clearance_vocabularies_enforced(
    mig_db: str, column: str, bad_value: str
) -> None:
    role = bad_value if column == "role" else "'analyst'"
    clearance = bad_value if column == "clearance_tlp" else "'AMBER'"
    with pytest.raises(asyncpg.PostgresError):
        _sql(
            TEST_DB,
            "INSERT INTO users (email, password_hash, role, clearance_tlp) VALUES"
            f" ('x@acme.example','hash',{role},{clearance})",
        )


def test_api_token_expiry_check_constraint(mig_db: str) -> None:
    _sql(
        TEST_DB,
        "INSERT INTO users (email, password_hash, role, clearance_tlp)"
        " VALUES ('seed@acme.example','hash','analyst','AMBER')",
    )
    # CHECK (expires_at IS NULL OR expires_at > created_at) — violation must be rejected.
    with pytest.raises(asyncpg.PostgresError):
        _sql(
            TEST_DB,
            "INSERT INTO api_tokens (name, token_hash, scopes, created_by, expires_at)"
            " SELECT 'bad','h','{}'::text[], id,"
            " timestamp with time zone '2000-01-01T00:00:00+00'"
            " FROM users WHERE email='seed@acme.example'",
        )


def test_seeded_rows_survive_second_revision(mig_db: str) -> None:
    """Seeded-row pattern: rows written at revision 0001 survive head→0001→head."""
    down = _alembic("downgrade", "0001_auth")
    assert down.returncode == 0, f"partial downgrade failed:\n{down.stderr}"
    _sql(
        TEST_DB,
        "INSERT INTO users (email, password_hash, role, clearance_tlp)"
        " VALUES ('survive@acme.example','hash','admin','GREEN')",
    )
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, f"re-upgrade failed:\n{up.stderr}"
    rows = _sql(TEST_DB, "SELECT email FROM users WHERE email='survive@acme.example'")
    assert len(rows) == 1


def test_audit_log_is_monthly_partitioned(mig_db: str) -> None:
    """Rows route to monthly partition children by created_at."""
    _sql(
        TEST_DB,
        "INSERT INTO audit_log (action, created_at) VALUES"
        " ('test.probe', timestamp with time zone '2026-03-15T10:00:00+00')",
    )
    rows = _sql(
        TEST_DB,
        "SELECT tableoid::regclass::text AS part FROM audit_log WHERE action='test.probe'",
    )
    assert len(rows) == 1 and "_2026_03" in rows[0]["part"]  # type: ignore[index]
