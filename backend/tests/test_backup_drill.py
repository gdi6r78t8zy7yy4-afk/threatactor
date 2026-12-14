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
from db_utils import compose_stack_running, env_file_value, fresh_database, pg_params, seed_users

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


def _drill_compose_env() -> dict[str, str]:
    """Compose env for the drill script. Under `make ci` the integration tier runs
    against the ephemeral TEST stack (POSTGRES_PORT != 5432): scratch DBs live there,
    so the drill's compose exec must target that project too — otherwise psql runs
    inside the DEV postgres and every scratch database "does not exist"."""
    env = os.environ.copy()
    if os.environ.get("POSTGRES_PORT", "5432") != "5432":
        env["COMPOSE_FILE"] = "docker-compose.yml:docker-compose.test.yml"
        env["COMPOSE_PROJECT_NAME"] = "threatactors-test"
    return env


# KI-026: this suite drives `docker compose exec postgres` — it needs a RUNNING compose
# stack (dev stack locally, threatactors-test under `make ci`). GitHub Actions runs
# service containers instead: no compose project exists there. Skip with a reason rather
# than fail; the suite still runs in every local `make ci` integration tier.
if not compose_stack_running(_drill_compose_env()):
    pytest.skip(
        "requires a live compose stack with a running postgres service (dev stack, or "
        "threatactors-test under `make ci`); GH Actions runs service containers instead "
        "— see KI-026",
        allow_module_level=True,
    )


def _run_drill(*args: str, skip_dump: bool = False) -> subprocess.CompletedProcess[str]:
    env = _drill_compose_env()
    # POSTGRES_DB is deliberately NOT requested: backup-drill.sh only uses it as the
    # DEFAULT source-DB argument, and every call site passes SRC_DB explicitly. Requesting
    # it made this suite depend on the host .env — gitignored and absent on CI, so the
    # integration tier died here with FileNotFoundError (KI-025, run 49357610687).
    keys = ("POSTGRES_USER", "POSTGRES_PASSWORD")
    env.update({k: env_file_value(k) for k in keys})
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


# --- KI-020 close-out: automated backup sidecar contract --------------------------------

def test_scheduled_backup_script_contract() -> None:
    """The sidecar must dump immediately (not after first sleep), write atomically, and prune."""
    import re

    script = Path(__file__).resolve().parents[2] / "scripts" / "scheduled-backup.sh"
    text = script.read_text()
    assert "pg_dump" in text
    assert "--format=custom" in text
    # atomic: dump to temp then mv — a killed run must never leave a half-file
    assert re.search(r"\bmv\s+\"?\$?\{?tmp", text), "dump must stage to tmp and move atomically"
    # retention pruning present, driven by BACKUP_KEEP_COUNT
    assert "BACKUP_KEEP_COUNT" in text and ("tail -n +" in text or "-mtime" in text)


def test_compose_backups_profile_service() -> None:
    """`--profile backups` must add a sidecar on the SAME postgres image (client/server match),
    writing to a named volume, without joining the default `make api` dependency chain."""
    import yaml

    compose = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    doc = yaml.safe_load(compose.read_text())
    svc = doc["services"]["backups"]
    assert svc["profiles"] == ["backups"], "must be profile-gated — default stack unchanged"
    assert svc["image"] == doc["services"]["postgres"]["image"], "pg_dump client must match server"
    assert any("/dumps" in str(v) for v in svc["volumes"])
    wired = "scheduled-backup.sh" in str(svc.get("command", "")) or any(
        "scheduled-backup.sh" in str(v) for v in svc["volumes"]
    )
    assert wired, "sidecar must execute scripts/scheduled-backup.sh"
    assert "backup-dumps" in doc["volumes"], "dumps must survive container recreation"
