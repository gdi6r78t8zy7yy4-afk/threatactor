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
from db_utils import compose_stack_running, fresh_database, pg_params, seed_users

pytestmark = pytest.mark.integration

SRC_DB = "threatactors_bkside"
EMPTY_DB = "threatactors_bkempty"
PRECIOUS_DB = "p808_precious_db"  # F-02b: a pre-existing DB the drill must NEVER touch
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


# KI-026: this suite drives the REAL backups container via `docker compose run` against a
# RUNNING compose stack (dev stack locally, threatactors-test under `make ci`). GitHub
# Actions runs service containers instead: no compose project exists there, so
# PGHOST=postgres cannot resolve inside the one-off container. Skip with a reason rather
# than fail; the suite still runs in every local `make ci` integration tier.
if not compose_stack_running(_compose_env()):
    pytest.skip(
        "requires a live compose stack with a running postgres service (dev stack, or "
        "threatactors-test under `make ci`); GH Actions runs service containers instead "
        "— see KI-026",
        allow_module_level=True,
    )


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
    _compose_run(
        "sh", "-c",
        "rm -f /dumps/*.dump /dumps/*.sha256 /dumps/*.verified /dumps/last-drill-status.json"
        " /dumps/last-drill-status.json.tmp /dumps/.p808-*",
    )
    yield
    _compose_run(
        "sh", "-c",
        "rm -f /dumps/*.dump /dumps/*.sha256 /dumps/*.verified /dumps/last-drill-status.json"
        " /dumps/last-drill-status.json.tmp /dumps/.p808-*",
    )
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
        # F-05 (QA review 13): pin the DRILL-failure status marker — this path was
        # previously unpinned (only the capture-failure path asserted ok=false).
        # STRENGTHENING PIN: passes against the pre-fix implementation by design.
        status = _status_file()
        assert status.get("ok") is False, (
            f"drill failure must be recorded in the status file: {status}"
        )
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
        # F-07 (QA review 13): no sleep needed any more — mktemp-unique dump filenames
        # make same-second captures structurally impossible to collide. (The old
        # sleep-1 worked around the second-granularity hazard instead of fixing it.)

    # F-06 (QA review 13): assert prune by IDENTITY — the surviving sidecar must be the
    # survivor's OWN (dump name + ".sha256"); "1 dump + 1 sidecar" alone also passes when
    # the survivor is dump #1 with sidecar #2. STRENGTHENING PIN: passes against the
    # pre-fix implementation by design (prune already deletes sidecars with their dumps).
    listing = _compose_run("sh", "-c", "ls -1 /dumps/*.dump /dumps/*.sha256 2>/dev/null")
    names = sorted(listing.stdout.split())
    dumps = [n for n in names if n.endswith(".dump")]
    sidecars = [n for n in names if n.endswith(".sha256")]
    assert len(dumps) == 1 and len(sidecars) == 1, f"prune left orphans: {names!r}"
    assert sidecars[0] == dumps[0] + ".sha256", f"sidecar/dump pairing broken: {names!r}"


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


# --- QA review 13 remediation: identity guard, KEEP validation, status-file hardening ----


def test_drill_refuses_scratch_name_equal_to_source_db(side_db: str) -> None:
    """F-02a (QA review 13, Major): a scratch name equal to the SOURCE database must be
    refused — the drill may never DROP a database it did not create. QA proved the
    pre-fix script silently DROPped a real DB (with data) and reported OK."""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={"PGDATABASE": side_db, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a"},
    )
    assert proc.returncode == 0, proc.stderr[-400:]
    dump = _latest_dump()

    assert _db_exists(side_db), "precondition: source DB must exist before the drill"
    users_before = _row_count(side_db, "users")

    proc = _compose_run(
        "sh", "/ops/verify-backup.sh", dump, side_db,
        env_extra={"VERIFY_SCRATCH_DB": side_db},
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, (
        f"drill ACCEPTED a scratch name equal to the source DB — identity guard missing:\n{out}"
    )
    assert "refus" in out.lower(), f"drill must refuse loudly:\n{out}"
    assert _db_exists(side_db), "source DB was destroyed by the drill"
    assert _row_count(side_db, "users") == users_before, "source DB data was altered"


def test_drill_refuses_scratch_name_of_existing_unrelated_db(side_db: str) -> None:
    """F-02b (stronger than QA's PGDATABASE-equality suggestion): the guard must refuse
    ANY pre-existing database the script did not create — not just the source DB. A
    dedicated scratch name holding a real table + row must survive, data intact.

    WARNING: run against the PRE-FIX implementation this test DESTROYS PRECIOUS_DB —
    that destruction is the red evidence; the finally-block re-creates nothing, the
    fixture-level _clean_volume does not need it (the DB is dropped, not left)."""
    _drop(PRECIOUS_DB)
    _sql("postgres", "CREATE DATABASE " + PRECIOUS_DB)  # type: ignore[call-overload]
    try:
        _sql(PRECIOUS_DB, "CREATE TABLE precious_note (id integer, note text)")
        _sql(PRECIOUS_DB, "INSERT INTO precious_note VALUES (1, 'do not destroy')")

        proc = _compose_run(
            "sh", "/ops/scheduled-backup.sh",
            env_extra={
                "PGDATABASE": side_db, "RUN_ONCE": "1",
                "VERIFY_SCRATCH_DB": "p808_scratch_a",
            },
        )
        assert proc.returncode == 0, proc.stderr[-400:]
        dump = _latest_dump()

        proc = _compose_run(
            "sh", "/ops/verify-backup.sh", dump, PRECIOUS_DB,
            env_extra={"VERIFY_SCRATCH_DB": PRECIOUS_DB},
        )
        out = proc.stdout + proc.stderr
        assert proc.returncode != 0, (
            f"drill ACCEPTED an unrelated pre-existing DB as scratch — identity guard "
            f"missing:\n{out}"
        )
        assert "refus" in out.lower(), f"drill must refuse loudly:\n{out}"
        assert _db_exists(PRECIOUS_DB), "precious DB was destroyed by the drill"
        assert _row_count(PRECIOUS_DB, "precious_note") == 1, "precious row was lost"
    finally:
        _drop(PRECIOUS_DB)


@pytest.mark.parametrize("keep", ["-1", "abc"])
def test_invalid_keep_count_never_prunes(side_db: str, keep: str) -> None:
    """F-03a (QA review 13, Major): BACKUP_KEEP_COUNT = -1 / non-numeric must NEVER
    delete dumps — QA measured every dump (including the fresh one) being wiped.
    Contract: invalid keep → no pruning at all + a visible warning + the fresh dump
    survives. (0 is covered by the same <1 rule; -1 and non-numeric are the red cases.)"""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={
            "PGDATABASE": side_db, "RUN_ONCE": "1",
            "BACKUP_KEEP_COUNT": keep, "VERIFY_SCRATCH_DB": "p808_scratch_a",
        },
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"sidecar must survive a misconfigured keep count:\n{out}"
    dumps = _compose_run("sh", "-c", "ls -1 /dumps/*.dump 2>/dev/null")
    assert dumps.returncode == 0 and dumps.stdout.strip(), (
        "fresh dump was deleted by a misconfigured BACKUP_KEEP_COUNT"
    )
    assert "WARNING" in out, f"misconfigured BACKUP_KEEP_COUNT must warn visibly:\n{out}"


def test_failed_capture_keeps_prior_dumps(side_db: str) -> None:
    """F-03b: a FAILED-capture iteration must skip pruning — the log promise
    'keeping prior dumps' has to be true exactly when it matters (QA review 13 F-03:
    prune ran on failed-capture iterations, deleting prior dumps under a valid KEEP)."""
    seed = _compose_run(
        "sh", "-c", "for i in 1 2 3; do printf x > /dumps/p808-prior-${i}.dump; done"
    )
    assert seed.returncode == 0, seed.stderr[-400:]

    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={
            "PGDATABASE": "threatactors_no_such_db", "RUN_ONCE": "1",
            "BACKUP_KEEP_COUNT": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a",
        },
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"sidecar must survive a failed capture:\n{out}"
    assert "FAILED" in out.upper(), out
    left = _compose_run("sh", "-c", "ls -1 /dumps/*.dump 2>/dev/null | wc -l")
    assert left.stdout.strip() == "3", (
        "failed capture pruned prior dumps (KEEP=1 must not delete on a failed capture): "
        f"{left.stdout!r}"
    )


def test_status_file_parses_with_control_char_in_db_name(side_db: str) -> None:
    """F-04 (QA review 13): a control character in PGDATABASE (operator .env typo) must
    not produce a status file that json.loads rejects — QA reproduced JSONDecodeError
    with 0x01/0x0b surviving json_safe. The capture fails (no such DB); what must hold
    is that the FAILURE MARKER still parses."""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={
            "PGDATABASE": "threatactors\x01bkside", "RUN_ONCE": "1",
            "VERIFY_SCRATCH_DB": "p808_scratch_a",
        },
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"sidecar must survive the failed capture:\n{out}"
    status = _status_file()  # json.loads — raises if a control char reached the file
    assert status.get("ok") is False, f"failure marker expected: {status}"


def test_orphan_sidecar_is_reaped(side_db: str) -> None:
    """F-06 (QA review 13): an orphan .sha256 (its dump removed externally) is never
    reaped by the count-based prune and 'would poison any checksum sweep' (script's own
    comment). After one successful capture the orphan must be gone."""
    seed = _compose_run(
        "sh", "-c",
        "printf 'deadbeef  /dumps/p808-orphan.dump\\n' > /dumps/p808-orphan.dump.sha256",
    )
    assert seed.returncode == 0, seed.stderr[-400:]

    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={"PGDATABASE": side_db, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": "p808_scratch_a"},
    )
    assert proc.returncode == 0, proc.stderr[-400:]

    left = _compose_run("sh", "-c", "ls /dumps/p808-orphan.dump.sha256 2>&1")
    assert left.returncode != 0, (
        f"orphan .sha256 survived prune — checksum sweeps would trip over it: {left.stdout}"
    )


# --- P9-04 / KI-021: leading-zero keep counts must be rejected, not octal-misparsed -----


@pytest.mark.parametrize("keep", ["08", "014", "0078"])
def test_leading_zero_keep_count_rejected_not_octal_misparsed(side_db: str, keep: str) -> None:
    """KI-021 (QA review 13 F-10): BACKUP_KEEP_COUNT values with a LEADING ZERO must be
    rejected up front like any other malformed keep count — loud warning, pruning disabled
    for the run, fresh dump kept. Pre-fix the F-03 case only checked "contains a nonzero
    digit", so '08' was accepted and then ``$((08 + 1))`` hit a busybox-ash OCTAL arithmetic
    error (8/9 are not octal digits) that aborted the prune subshell silently; '014' was
    worse — it parsed as octal 12 and over-pruned. The fix rejects any value starting with
    '0' (pattern ^[1-9][0-9]*$), so no leading-zero value ever reaches arithmetic. This test
    is RED against the pre-fix script (no warning emitted) and green after the fix."""
    proc = _compose_run(
        "sh", "/ops/scheduled-backup.sh",
        env_extra={
            "PGDATABASE": side_db, "RUN_ONCE": "1",
            "BACKUP_KEEP_COUNT": keep, "VERIFY_SCRATCH_DB": "p808_scratch_a",
        },
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"sidecar must survive a leading-zero keep count:\n{out}"
    assert "WARNING" in out, (
        f"leading-zero BACKUP_KEEP_COUNT='{keep}' must warn + disable pruning (KI-021):\n{out}"
    )
    dumps = _compose_run("sh", "-c", "ls -1 /dumps/*.dump 2>/dev/null")
    assert dumps.returncode == 0 and dumps.stdout.strip(), (
        f"fresh dump was deleted by leading-zero BACKUP_KEEP_COUNT='{keep}'"
    )
