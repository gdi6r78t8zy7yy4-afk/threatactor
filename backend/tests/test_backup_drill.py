"""P7-03 backup/restore drill — integration tier (needs the live compose Postgres).

The drill is only worth running if it can FAIL: a dump that restores into an empty or
half-restored database must exit non-zero, loudly. So this suite pins both directions —
a clean drill exits 0 with checksums matching, and a tampered restore target is detected
by the compare phase (SKIP_DUMP=1 re-verifies an existing pair without re-dumping).

Row counts alone would miss in-place UPDATEs; per-table md5 over ordered full-row text
catches value drift regardless of physical row order. Seed data deliberately includes
commas, quotes and newlines — checksum torture, not just happy-path names.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest
from db_utils import env_file_value, fresh_database, pg_params, seed_users

pytestmark = pytest.mark.integration

SRC_DB = "threatactors_bksrc"
TGT_DB = "threatactors_bktgt"
REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "backup-drill.sh"

USERS: list[tuple[str, str, str, str]] = [
    ("bkdrill-admin@acme.example", "BkDrill-Admin-Pw1!", "admin", "GREEN"),
]

NASTY_NAMES = [
    "Fancy Bear, 'the' one",  # comma + quotes
    "Multiline\nActor",  # newline inside a value
    "unicode: 熊猫ＡＢＣ",
    "empty-desc-actor",
    "trailing space actor ",
]


def _seed_actors(db: str) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            for i, name in enumerate(NASTY_NAMES):
                await conn.execute(
                    "INSERT INTO threat_actor (name, description) VALUES ($1, $2)",
                    name,
                    f"drill seed {i}" if i % 2 else None,
                )
        finally:
            await conn.close()

    asyncio.run(run())


@pytest.fixture(scope="module")
def bk_db() -> Iterator[str]:
    yield from fresh_database(
        SRC_DB, seed=lambda d: (seed_users(d, USERS), _seed_actors(d))
    )


def _run_drill(*args: str, skip_dump: bool = False) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    keys = ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB")
    env.update({k: env_file_value(k) for k in keys})
    # Under `make ci` the integration tier runs against the ephemeral TEST stack
    # (POSTGRES_PORT != 5432): scratch DBs live there, so the drill's compose exec must
    # target that project too — otherwise psql runs inside the DEV postgres and every
    # scratch database "does not exist".
    if os.environ.get("POSTGRES_PORT", "5432") != "5432":
        env["COMPOSE_FILE"] = "docker-compose.yml:docker-compose.test.yml"
        env["COMPOSE_PROJECT_NAME"] = "threatactors-test"
    if skip_dump:
        env["SKIP_DUMP"] = "1"
    return subprocess.run(
        ["bash", str(SCRIPT), *args], cwd=REPO_ROOT, env=env,
        capture_output=True, text=True, timeout=300,
    )


def _drop(db: str) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                f" WHERE datname='{db}' AND pid <> pg_backend_pid()"
            )
            await conn.execute(f"DROP DATABASE IF EXISTS {db}")
        finally:
            await conn.close()

    asyncio.run(run())


@pytest.fixture(autouse=True)
def _cleanup_tgt() -> Iterator[None]:
    yield
    _drop(TGT_DB)


def test_full_drill_dumps_restores_and_verifies(bk_db: str) -> None:
    """Clean drill: exit 0, target created from dump, every table's count+checksum matches."""
    proc = _run_drill(SRC_DB, TGT_DB)
    assert proc.returncode == 0, f"drill failed:\n{proc.stdout}\n{proc.stderr}"
    assert "CHECKSUMS MATCH" in proc.stdout
    # The nasty seed rows must survive the round trip verbatim — checksum equality alone
    # would also hold if BOTH sides were wrong, so verify content on the restored copy too.
    async def check() -> None:
        conn = await asyncpg.connect(**pg_params(TGT_DB))  # type: ignore[arg-type]
        try:
            names = {r["name"] for r in await conn.fetch("SELECT name FROM threat_actor")}
            assert set(NASTY_NAMES) <= names
            n_users = await conn.fetchval("SELECT count(*) FROM users")
            assert n_users >= 1
        finally:
            await conn.close()

    asyncio.run(check())


def test_compare_phase_detects_tampered_restore(bk_db: str) -> None:
    """Integrity gate: a deleted row in the restored copy must make the drill exit non-zero."""
    # Ensure target exists (idempotent full drill).
    first = _run_drill(SRC_DB, TGT_DB)
    assert first.returncode == 0, first.stderr[-400:]

    async def tamper() -> None:
        conn = await asyncpg.connect(**pg_params(TGT_DB))  # type: ignore[arg-type]
        try:
            await conn.execute("DELETE FROM threat_actor WHERE name = $1", NASTY_NAMES[0])
        finally:
            await conn.close()

    asyncio.run(tamper())

    second = _run_drill(SRC_DB, TGT_DB, skip_dump=True)
    assert second.returncode != 0, "tampered restore passed the integrity check!"
    assert "threat_actor" in (second.stdout + second.stderr)


def test_in_place_update_detected_not_just_row_count(bk_db: str) -> None:
    """Row counts match but values differ — checksums must catch what counting misses."""
    first = _run_drill(SRC_DB, TGT_DB)
    assert first.returncode == 0, first.stderr[-400:]

    async def tamper() -> None:
        conn = await asyncpg.connect(**pg_params(TGT_DB))  # type: ignore[arg-type]
        try:
            await conn.execute(
                "UPDATE threat_actor SET description = 'silently altered' WHERE name = $1",
                NASTY_NAMES[1],
            )
        finally:
            await conn.close()

    asyncio.run(tamper())

    second = _run_drill(SRC_DB, TGT_DB, skip_dump=True)
    assert second.returncode != 0, "in-place UPDATE slipped past the checksum comparison"
