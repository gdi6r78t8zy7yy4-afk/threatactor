"""P8-08 (KI-020 residual) — automated restore drill for the backup sidecar.

scheduled-backup.sh captured dumps since P7 close-out but nothing ever proved a stored
dump could be RESTORED. This suite pins the closed loop: every dump gets a sha256
sidecar, and each capture is followed by an in-container drill that restores the dump
into a scratch database and proves it is a real platform database (alembic_version +
core tables present). A corrupt or wrong-database dump must fail the drill loudly.
Both outcomes are recorded in /dumps/last-drill-status.json {ok, ts, detail} — dump
failures included (acceptance: failure marker; a broken capture must never kill the
sidecar loop, and a failed drill must never stop backups).

Integration tier: runs the REAL scripts inside the REAL backups container (postgres:16-
alpine) against whichever compose stack the integration tier targets — same project-file
switch as test_backup_drill.py, so `make ci` exercises the ephemeral test stack.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest
from db_utils import fresh_database, pg_params, seed_users

pytestmark = pytest.mark.integration

SRC_DB = "threatactors_bkside"
EMPTY_DB = "threatactors_bkempty"
REPO_ROOT = Path(__file__).resolve().parents[2]

USERS: list[tuple[str, str, str, str]] = [
    ("bkside-admin@acme.example", "BkSide-Admin-Pw1!", "admin", "GREEN"),
]


def _compose_env() -> dict[str, str]:
    env = os.environ.copy()
    # Same stack switch as test_backup_drill.py: under `make ci` the integration tier's
    # Postgres lives in the ephemeral threatactors-test project.
    if os.environ.get("POSTGRES_PORT", "5432") != "5432":
        env["COMPOSE_FILE"] = "docker-compose.yml:docker-compose.test.yml"
        env["COMPOSE_PROJECT_NAME"] = "threatactors-test"
    env["COMPOSE_PROFILES"] = "backups"  # the sidecar service is profile-gated
    return env


def _compose_run(
    *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = _compose_env()
    # Harness fix (P8-08): compose does NOT forward the client environment into `run`
    # containers (verified on v5.8.1: the container only saw compose-file defaults, so
    # RUN_ONCE/PGDATABASE/scratch overrides were silently lost and every sidecar call
    # looped forever). Pass test knobs explicitly with -e KEY=VALUE — that form overrides
    # the service `environment:` entries and works on every compose v2+ release.
    passthrough: list[str] = []
    if env_extra:
        for key, value in env_extra.items():
            passthrough.extend(["-e", f"{key}={value}"])
    return subprocess.run(
        ["docker", "compose", "run", "--rm", "--no-deps", *passthrough, "backups", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def _sql(db: str, statement: str) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            await conn.execute(statement)
        finally:
            await conn.close()

    asyncio.run(run())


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


def _db_exists(db: str) -> bool:
    """True iff `db` exists on the target Postgres. Parameterised — test helper."""

    async def run() -> bool:
        conn = await asyncpg.connect(**pg_params("postgres"))  # type: ignore[arg-type]
        try:
            return bool(
                await conn.fetchval(
                    "SELECT count(*) FROM pg_database WHERE datname = $1", db
                )
            )
        finally:
            await conn.close()

    return asyncio.run(run())


def _row_count(db: str, table: str) -> int:
    """Row count of a fixed, test-internal table name (never user input)."""

    async def run() -> int:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            return int(await conn.fetchval(f"SELECT count(*) FROM {table}"))
        finally:
            await conn.close()

    return asyncio.run(run())


@pytest.fixture(scope="module")
def side_db() -> Iterator[str]:
    yield from fresh_database(SRC_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _clean_volume(side_db: str) -> Iterator[None]:  # noqa: B008 — pytest idiom
    """Start and end each test with an empty dumps volume and no scratch DBs."""
    _compose_run("sh", "-c", "rm -f /dumps/*.dump /dumps/*.sha256 /dumps/last-drill-status.json")
    yield
    _compose_run("sh", "-c", "rm -f /dumps/*.dump /dumps/*.sha256 /dumps/last-drill-status.json")
    for db in ("threatactors_verify_scratch", "p808_scratch_a"):
        _drop(db)


def _latest_dump() -> str:
    proc = _compose_run("sh", "-c", "ls -1t /dumps/*.dump | head -1")
    assert proc.returncode == 0 and proc.stdout.strip(), f"no dump found: {proc.stderr}"
    return proc.stdout.strip()


def _status_file() -> dict[str, object]:
    """Read /dumps/last-drill-status.json from the sidecar volume ({ok, ts, detail})."""
    import json

    proc = _compose_run("sh", "-c", "cat /dumps/last-drill-status.json")
    assert proc.returncode == 0, f"no last-drill-status.json: {proc.stderr}"
    data = json.loads(proc.stdout)
    assert isinstance(data, dict), f"status file is not a JSON object: {data!r}"
    return data


def test_sidecar_dumps_checksums_and_drills(side_db: str) -> None:
    """One RUN_ONCE pass: dump + sha256 sidecar + drill that restores it clean."""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={"PGDATABASE": side_db, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a"},
    )
    assert proc.returncode == 0, f"sidecar failed:\n{proc.stdout}\n{proc.stderr}"
    out = proc.stdout + proc.stderr
    assert "backup: wrote" in out and "checksum" in out, out
    assert "verify-backup: OK" in out, f"drill did not report OK:\n{out}"

    dump = _latest_dump()
    check = _compose_run("sh", "-c", f"ls {dump} && ls {dump}.sha256")
    assert check.returncode == 0, f"missing dump or sidecar: {check.stderr}"

    status = _status_file()
    assert status.get("ok") is True, f"status file must report success: {status}"
    assert isinstance(status.get("ts"), str) and status.get("ts"), (
        f"status file missing ts: {status}"
    )
    assert isinstance(status.get("detail"), str) and status.get("detail"), (
        f"status file missing detail: {status}"
    )


def test_corrupt_dump_fails_drill(side_db: str) -> None:
    """Truncating a dump must make the drill exit non-zero on checksum mismatch."""
    first = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={"PGDATABASE": side_db, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a"},
    )
    assert first.returncode == 0, first.stderr[-400:]
    dump = _latest_dump()

    corrupt = _compose_run(
        "sh", "-c", f'head -c 200 "{dump}" > "{dump}.cut" && mv "{dump}.cut" "{dump}"'
    )
    assert corrupt.returncode == 0, corrupt.stderr[-400:]

    proc = _compose_run(
        "sh", "/ops/verify-backup.sh", dump, "p808_scratch_a",
        env_extra={"VERIFY_SCRATCH_DB": "p808_scratch_a"},
    )
    assert proc.returncode != 0, "corrupt dump passed the drill — verification is theatre"
    out = (proc.stdout + proc.stderr).lower()
    assert "checksum" in out
    # F-01 (QA review 13): exit-non-zero + "checksum" alone were satisfied by a mutant
    # with the gate neutered — it still exits 1 (via a pg_restore error) and prints the
    # "checksum OK" line. Pin the gate REFUSAL wording itself (the phrase operators grep
    # for) and prove the refusal path never creates a scratch database.
    assert "checksum mismatch" in out, (
        "drill failed for the wrong reason — the checksum gate did not refuse:\n"
        f"{proc.stdout}\n{proc.stderr}"
    )
    assert not _db_exists("p808_scratch_a"), "checksum refusal must not create a scratch DB"


def test_empty_database_dump_fails_drill_but_capture_survives(side_db: str) -> None:
    """A dump of a tableless database must fail the alembic_version/core-table check,
    while the sidecar itself keeps capturing (exit 0) — drill failure never stops backups."""
    _drop(EMPTY_DB)
    _sql("postgres", "CREATE DATABASE " + EMPTY_DB)  # type: ignore[call-overload]
    try:
        proc = _compose_run(
            "sh", "/ops/scheduled-backup.sh",
            env_extra={
                "PGDATABASE": EMPTY_DB, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a"
            },
        )
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, f"sidecar must survive a failed drill:\n{out}"
        assert "VERIFY FAILED" in out, out
        assert _latest_dump(), "capture must still have written the dump file"
    finally:
        _drop(EMPTY_DB)


def test_prune_removes_checksum_sidecars(side_db: str) -> None:
    """KEEP=1 across two captures leaves exactly one .dump and its matching .sha256."""
    for _ in range(2):
        proc = _compose_run(
            "sh", "/ops/scheduled-backup.sh",
            env_extra={
                "PGDATABASE": side_db,
                "RUN_ONCE": "1",
                "BACKUP_KEEP_COUNT": "1",
                "VERIFY_SCRATCH_DB": "p808_scratch_a",
            },
        )
        assert proc.returncode == 0, proc.stderr[-400:]
        # UTC timestamps are second-granularity — force a distinct filename.
        _compose_run("sh", "-c", "sleep 1")

    counts = _compose_run(
        "sh", "-c",
        'printf \'%s %s\\n\' "$(ls -1 /dumps/*.dump 2>/dev/null | wc -l)"'
        ' "$(ls -1 /dumps/*.sha256 2>/dev/null | wc -l)"',
    )
    assert counts.stdout.split() == ["1", "1"], f"prune left orphans: {counts.stdout!r}"


def test_dump_failure_recorded_in_status_file(side_db: str) -> None:
    """A failing capture (source DB does not exist) records ok=false in the status file;
    the sidecar itself survives (exit 0) — a broken capture must not kill the loop."""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={
            "PGDATABASE": "threatactors_no_such_db",
            "RUN_ONCE": "1",
            "VERIFY_SCRATCH_DB": "p808_scratch_a",
        },
    )
    assert proc.returncode == 0, (
        f"sidecar must survive a failed capture:\n{proc.stdout}\n{proc.stderr}"
    )
    assert "FAILED" in (proc.stdout + proc.stderr).upper()
    status = _status_file()
    assert status.get("ok") is False, f"status file must report failure: {status}"
    assert status.get("detail"), f"failure detail must explain: {status}"
