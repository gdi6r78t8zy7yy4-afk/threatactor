"""P9-04 — off-host encrypted backup replication (restic → S3) + restore-from-S3 proof.

ADR-028 decision 3: a **restic** (encrypted, versioned) repository on S3-compatible object
storage, with scheduled off-host replication of the *verified* dumps. The P8-08
capture+checksum+drill chain is unchanged; this suite proves the off-host leg and, above all,
that a dump restored FROM S3 is a real, restorable platform database.

VEHICLE SUBSTITUTION (recorded honestly, QA scrutiny welcome): the task named MinIO, but
MinIO is no longer anonymously pullable — its Docker Hub repository was deleted (2026-09-11)
and quay.io/minio/minio now rejects anonymous pulls (401) — and it is unmaintained (the
upstream repo is archived; SeaweedFS's own README discourages it). This suite therefore
substitutes **SeaweedFS**, a real, actively-maintained, digest-pinned S3-API object store
whose README explicitly lists restic as a supported client. The contract is preserved: a REAL
S3-API target (no production credentials, no in-process fakes), profile-gated, digest-pinned.
Production S3 (Backblaze B2 / Wasabi / AWS / MinIO-on-another-host) is an endpoint+credentials
config swap — documented, never required for this evidence.

The end-to-end test drives the REAL chain against a REAL S3-API target:
  capture a dump (nasty seed rows) → sidecar verifies + marks it → offhost-replicate.sh
  replicates it into the restic repo on SeaweedFS → `restic restore` pulls it back →
  pg_restore into a scratch DB under the owner credential → data verified. A dump that failed
  verification is NEVER replicated as a good copy, and the status file never claims a copy
  that does not exist.

Integration tier. KI-026: like the sidecar/drill suites this drives REAL containers against a
REAL compose stack, so it skips with a reason when the stack is unavailable (GitHub Actions
runs service containers — no compose project — hence this suite skips remotely and runs in
the local `make ci` integration tier). The SeaweedFS S3 target lives in docker-compose.test.yml,
so this suite always targets the ephemeral test stack (threatactors-test).
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest
import yaml
from db_utils import (
    compose_stack_running,
    env_file_value,
    fresh_database,
    pg_params,
    seed_users,
)

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]
OFFHOST_SCRIPT = REPO_ROOT / "scripts" / "offhost-replicate.sh"

# The off-host chain needs the SeaweedFS S3 target, which lives in the TEST overlay — so this
# suite always targets the ephemeral test stack, exactly like `make ci` does.
SRC_DB = "threatactors_p904src"
RESTORE_DB = "threatactors_p904restore"  # scratch DB the S3-restored dump is pg_restored into
VERIFY_SCRATCH = "p904_verify_scratch"

OFFHOST_BUCKET = "p904-offhost"
OFFHOST_ACCESS_KEY = "p904-test-access"
OFFHOST_SECRET_KEY = "p904-test-secret-key"  # synthetic, test-only — never a real credential
OFFHOST_RESTIC_PASSWORD = "p904-test-restic-password"  # synthetic, test-only
RESTIC_REPO = f"s3:http://seaweedfs:8333/{OFFHOST_BUCKET}"

USERS: list[tuple[str, str, str, str]] = [
    ("p904-admin@acme.example", "P904-Admin-Pw1!", "admin", "GREEN"),
]
NASTY_NAMES = [
    "Fancy Bear, 'the' one",  # comma + quotes
    "Multiline\nActor",  # newline inside a value
    "unicode: 熊猫ＡＢＣ",
]


def _load_compose_yaml(path: Path) -> dict[str, object]:
    """Load a compose file/overlay for structural inspection.

    Compose v2 overlays use the ``!override`` / ``!reset`` merge tags (docker-compose.test.yml
    uses them on ports/volumes), which PyYAML's ``safe_load`` rejects. Register passthrough
    constructors on a PRIVATE loader subclass (add_constructor on a subclass copies the
    constructor map, so the global SafeLoader is never polluted) and construct the underlying
    mapping/sequence.
    """

    class Loader(yaml.SafeLoader):
        pass

    def _passthrough(loader: yaml.SafeLoader, node: yaml.Node) -> object:
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_scalar(node)

    Loader.add_constructor("!override", _passthrough)
    Loader.add_constructor("!reset", lambda loader, node: None)
    result = yaml.load(path.read_text(), Loader=Loader)
    assert isinstance(result, dict), f"{path} did not parse to a mapping"
    return result  # type: ignore[return-value]


def _compose_env() -> dict[str, str]:
    env = os.environ.copy()
    env["COMPOSE_FILE"] = "docker-compose.yml:docker-compose.test.yml"
    env["COMPOSE_PROJECT_NAME"] = "threatactors-test"
    env["COMPOSE_PROFILES"] = "backups,offhost"  # sidecar + offhost replicator are profile-gated
    return env


# KI-026: this suite drives REAL containers (compose run/up) against a REAL compose stack.
# GitHub Actions runs service containers instead: no compose project exists there. Skip with a
# reason rather than fail; the suite still runs in every local `make ci` integration tier.
if not compose_stack_running(_compose_env()):
    pytest.skip(
        "requires a live compose stack with a running postgres service (dev stack, or "
        "threatactors-test under `make ci`); GH Actions runs service containers instead "
        "— see KI-026",
        allow_module_level=True,
    )


def _test_pg_port() -> str:
    """Port of the ephemeral test stack's Postgres (matches docker-compose.test.yml)."""
    v = os.environ.get("POSTGRES_TEST_PORT")
    if v:
        return v
    try:
        return env_file_value("POSTGRES_TEST_PORT")
    except KeyError:
        return "15432"


@pytest.fixture(scope="module")
def test_pg_port() -> Iterator[str]:
    """Point the shared DB helpers at the test stack's Postgres for this module, then restore."""
    prev = os.environ.get("POSTGRES_PORT")
    os.environ["POSTGRES_PORT"] = _test_pg_port()
    yield os.environ["POSTGRES_PORT"]
    if prev is None:
        os.environ.pop("POSTGRES_PORT", None)
    else:
        os.environ["POSTGRES_PORT"] = prev


def _run(
    service: str, *args: str, env_extra: dict[str, str] | None = None, timeout: int = 300
) -> subprocess.CompletedProcess[str]:
    """`docker compose run --rm --no-deps <service> ...` with explicit -e passthrough.

    The -e KEY=VALUE form is required: compose does NOT forward the client environment into
    `run` containers (P8-08 harness finding), so test knobs are passed explicitly.
    """
    env = _compose_env()
    passthrough: list[str] = []
    if env_extra:
        for key, value in env_extra.items():
            passthrough.extend(["-e", f"{key}={value}"])
    return subprocess.run(
        ["docker", "compose", "run", "--rm", "--no-deps", *passthrough, service, *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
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


def _seed_actors(db: str) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            for i, name in enumerate(NASTY_NAMES):
                await conn.execute(
                    "INSERT INTO threat_actor (name, description) VALUES ($1, $2)",
                    name,
                    f"p904 seed {i}" if i % 2 else None,
                )
        finally:
            await conn.close()

    asyncio.run(run())


@pytest.fixture(scope="module")
def offhost_db(test_pg_port: str) -> Iterator[str]:
    yield from fresh_database(SRC_DB, seed=lambda d: (seed_users(d, USERS), _seed_actors(d)))


@pytest.fixture(scope="module")
def seaweedfs() -> Iterator[str]:
    """Start the profile-gated SeaweedFS S3 target, wait until healthy, tear it down after."""
    env = _compose_env()
    up = subprocess.run(
        ["docker", "compose", "up", "-d", "--no-build", "seaweedfs"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert up.returncode == 0, f"could not start seaweedfs: {up.stderr}\n{up.stdout}"
    cid = subprocess.run(
        ["docker", "compose", "ps", "-q", "seaweedfs"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=30,
    ).stdout.strip()
    assert cid, "seaweedfs container id not found"
    deadline = time.time() + 120
    status = ""
    while time.time() < deadline:
        status = subprocess.run(
            [
                "docker", "inspect",
                "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                cid,
            ],
            capture_output=True, text=True, timeout=30,
        ).stdout.strip()
        if status == "healthy":
            break
        time.sleep(2)
    assert status == "healthy", f"seaweedfs did not become healthy (status={status!r})"
    yield RESTIC_REPO
    subprocess.run(
        ["docker", "compose", "rm", "-sf", "seaweedfs"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )


_CLEAN_CMDS = (
    "rm -f /dumps/*.dump /dumps/*.sha256 /dumps/*.verified "
    "/dumps/last-drill-status.json /dumps/last-copy-status.json "
    "/dumps/*.tmp /dumps/.p808-* /dumps/.p904-* 2>/dev/null; "
    "rm -rf /dumps/restore 2>/dev/null; true"
)


@pytest.fixture
def _clean_dumps() -> Iterator[None]:
    """Empty the shared dumps volume before AND after each functional test. NOT autouse: the
    contract pins above are pure file reads and must not pay for (or depend on) containers."""
    _run("backups", "sh", "-c", _CLEAN_CMDS)
    yield
    _run("backups", "sh", "-c", _CLEAN_CMDS)


# --- contract pins (no containers needed; these are the RED signal before implementation) ---


def test_offhost_script_exists_and_is_wired_for_restic() -> None:
    assert OFFHOST_SCRIPT.exists(), "scripts/offhost-replicate.sh must exist (P9-04)"
    text = OFFHOST_SCRIPT.read_text()
    assert "restic" in text, "the off-host script must drive restic"
    assert "BACKUP_OFFHOST_KEEP" in text, "the off-host script must honour a snapshot keep count"


def test_compose_offhost_service_profile_gated_digest_pinned() -> None:
    doc = _load_compose_yaml(REPO_ROOT / "docker-compose.yml")
    svc = doc["services"].get("offhost")
    assert svc is not None, (
        "docker-compose.yml must define an 'offhost' service (restic replication)"
    )
    assert svc.get("profiles") == ["offhost"], (
        "offhost must be profile-gated — default stack unchanged"
    )
    img = str(svc.get("image", ""))
    assert "restic" in img, f"offhost must use a restic image, got {img!r}"
    assert "@sha256:" in img, "offhost restic image must be digest-pinned"
    vols = " ".join(str(v) for v in svc.get("volumes", []))
    assert "backup-dumps" in vols, "offhost must mount the backup-dumps volume (reads dumps)"
    wired = "offhost-replicate.sh" in str(svc.get("command", "")) or any(
        "offhost-replicate.sh" in str(v) for v in svc.get("volumes", [])
    )
    assert wired, "offhost must execute scripts/offhost-replicate.sh"
    env = svc.get("environment", {})
    rp = str(env.get("RESTIC_PASSWORD", "")) if isinstance(env, dict) else ""
    assert ":?" in rp, "RESTIC_PASSWORD must be :? fail-by-name (P9-03 precedent)"


def test_compose_seaweedfs_profile_gated_digest_pinned() -> None:
    doc = _load_compose_yaml(REPO_ROOT / "docker-compose.test.yml")
    svc = doc["services"].get("seaweedfs")
    assert svc is not None, "docker-compose.test.yml must define a 'seaweedfs' S3-API target"
    assert svc.get("profiles") == ["offhost"], (
        "seaweedfs must be profile-gated — plain up never starts it"
    )
    img = str(svc.get("image", ""))
    assert "@sha256:" in img, "seaweedfs image must be digest-pinned"
    assert "seaweedfs" in img.lower(), "the S3 target must be the SeaweedFS image"


def test_env_example_documents_restic_password() -> None:
    text = (REPO_ROOT / ".env.example").read_text()
    assert "RESTIC_PASSWORD" in text, (
        ".env.example must document RESTIC_PASSWORD (new required secret)"
    )


# --- KI-021 discipline applied to the new BACKUP_OFFHOST_KEEP ------------------------------


def test_offhost_keep_count_leading_zero_rejected(
    _clean_dumps: None, seaweedfs: str, offhost_db: str
) -> None:
    """KI-021 fold-in: BACKUP_OFFHOST_KEEP with a leading zero must be rejected with a loud
    warning + safe fallback (never feed an octal-misparsable value to arithmetic), exactly like
    the BACKUP_KEEP_COUNT fix. Run one replication with KEEP=08 and require the warning."""
    # A verified dump must exist for the script to have something to do; capture one first.
    cap = _run("backups", "sh", "/ops/scheduled-backup.sh", env_extra={
        "PGDATABASE": SRC_DB, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": VERIFY_SCRATCH,
    })
    assert cap.returncode == 0, cap.stderr[-400:]
    proc = _run("offhost", "sh", "/ops/offhost-replicate.sh", env_extra={
        "RUN_ONCE": "1",
        "RESTIC_REPOSITORY": RESTIC_REPO,
        "RESTIC_PASSWORD": OFFHOST_RESTIC_PASSWORD,
        "AWS_ACCESS_KEY_ID": OFFHOST_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": OFFHOST_SECRET_KEY,
        "AWS_S3_FORCE_PATH_STYLE": "true",
        "AWS_REGION": "us-east-1",
        "BACKUP_OFFHOST_KEEP": "08",
    })
    out = proc.stdout + proc.stderr
    assert "WARNING" in out, (
        f"leading-zero BACKUP_OFFHOST_KEEP=08 must warn + fall back safely (KI-021):\n{out}"
    )


# --- the headline: restore-from-S3 end to end ----------------------------------------------


def test_restore_from_s3_produces_a_restorable_platform_database(
    _clean_dumps: None, seaweedfs: str, offhost_db: str
) -> None:
    """Full chain against a REAL S3-API target: capture → verify+mark → replicate (restic) →
    restore FROM S3 → pg_restore into a scratch DB → the nasty rows survive verbatim."""
    _drop(RESTORE_DB)

    # 1. capture + checksum + drill + verified marker (the unchanged P8-08 chain).
    cap = _run("backups", "sh", "/ops/scheduled-backup.sh", env_extra={
        "PGDATABASE": offhost_db, "RUN_ONCE": "1", "VERIFY_SCRATCH_DB": VERIFY_SCRATCH,
    }, timeout=300)
    out = cap.stdout + cap.stderr
    assert cap.returncode == 0, f"sidecar capture failed:\n{out}"
    assert "verify-backup: OK" in out, f"sidecar did not verify the dump:\n{out}"

    # 2. replicate the verified dump to the restic repo on SeaweedFS.
    rep = _run("offhost", "sh", "/ops/offhost-replicate.sh", env_extra={
        "RUN_ONCE": "1",
        "RESTIC_REPOSITORY": RESTIC_REPO,
        "RESTIC_PASSWORD": OFFHOST_RESTIC_PASSWORD,
        "AWS_ACCESS_KEY_ID": OFFHOST_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": OFFHOST_SECRET_KEY,
        "AWS_S3_FORCE_PATH_STYLE": "true",
        "AWS_REGION": "us-east-1",
        "BACKUP_OFFHOST_KEEP": "5",
    }, timeout=300)
    rout = rep.stdout + rep.stderr
    assert rep.returncode == 0, f"off-host replication failed:\n{rout}"

    # copy freshness must be recorded, ok=true, in a {ok,ts,detail}-shaped file.
    copy_status = _run("offhost", "sh", "-c", "cat /dumps/last-copy-status.json")
    assert copy_status.returncode == 0, f"no last-copy-status.json:\n{rout}"
    status = json.loads(copy_status.stdout)
    assert status.get("ok") is True, f"copy status must report success: {status}"
    assert isinstance(status.get("ts"), str) and status.get("ts"), (
        f"copy status missing ts: {status}"
    )
    assert isinstance(status.get("detail"), str) and status.get("detail"), status

    # 3. restore FROM S3 (restic) back out of the repo into a clean directory.
    rst = _run("offhost", "sh", "-c",
               "rm -rf /dumps/restore && mkdir -p /dumps/restore && "
               "restic -r $RESTIC_REPOSITORY restore latest --target /dumps/restore",
               env_extra={
                   "RESTIC_REPOSITORY": RESTIC_REPO,
                   "RESTIC_PASSWORD": OFFHOST_RESTIC_PASSWORD,
                   "AWS_ACCESS_KEY_ID": OFFHOST_ACCESS_KEY,
                   "AWS_SECRET_ACCESS_KEY": OFFHOST_SECRET_KEY,
                   "AWS_S3_FORCE_PATH_STYLE": "true",
                   "AWS_REGION": "us-east-1",
               }, timeout=300)
    assert rst.returncode == 0, f"restic restore from S3 failed:\n{rst.stdout}\n{rst.stderr}"

    located = _run("offhost", "sh", "-c", "find /dumps/restore -name '*.dump' | head -1")
    restored = located.stdout.strip()
    assert restored, f"restic restore produced no .dump under /dumps/restore:\n{rst.stdout}"

    # 4. pg_restore the S3-restored dump into a fresh scratch DB under the owner credential.
    _sql("postgres", "CREATE DATABASE " + RESTORE_DB)  # type: ignore[call-overload]
    try:
        pg = _run("backups", "sh", "-c",
                  f"pg_restore --no-owner --no-privileges --dbname={RESTORE_DB} '{restored}'",
                  timeout=300)
        assert pg.returncode == 0, (
            f"pg_restore of the S3-restored dump failed:\n{pg.stdout}\n{pg.stderr}"
        )

        # 5. verify: platform proof + the nasty seed rows survived the whole chain verbatim.
        async def check() -> None:
            conn = await asyncpg.connect(**pg_params(RESTORE_DB))  # type: ignore[arg-type]
            try:
                for t in ("alembic_version", "threat_actor"):
                    n = await conn.fetchval(
                        "SELECT count(*) FROM information_schema.tables"
                        " WHERE table_schema='public' AND table_name=$1", t
                    )
                    assert n == 1, f"S3-restored DB is not a platform DB — missing public.{t}"
                names = {r["name"] for r in await conn.fetch("SELECT name FROM threat_actor")}
                assert set(NASTY_NAMES) <= names, (
                    f"nasty seed rows did not survive restore-from-S3: {names!r}"
                )
                n_users = await conn.fetchval("SELECT count(*) FROM users")
                assert n_users >= 1, "restored DB lost the users table content"
            finally:
                await conn.close()

        asyncio.run(check())
    finally:
        _drop(RESTORE_DB)


def test_no_verified_dump_never_claims_a_good_copy(_clean_dumps: None, seaweedfs: str) -> None:
    """The status file must NEVER claim a good copy that does not exist: with no verified dump
    to replicate, the off-host script reports ok=false (not a false 'copied' marker)."""
    proc = _run("offhost", "sh", "/ops/offhost-replicate.sh", env_extra={
        "RUN_ONCE": "1",
        "RESTIC_REPOSITORY": RESTIC_REPO,
        "RESTIC_PASSWORD": OFFHOST_RESTIC_PASSWORD,
        "AWS_ACCESS_KEY_ID": OFFHOST_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": OFFHOST_SECRET_KEY,
        "AWS_S3_FORCE_PATH_STYLE": "true",
        "AWS_REGION": "us-east-1",
        "BACKUP_OFFHOST_KEEP": "5",
    }, timeout=300)
    # The off-host script must survive (exit 0) even with nothing to replicate — it records
    # the absence honestly rather than crashing.
    assert proc.returncode == 0, (
        f"off-host script must survive a no-verified-dump run:\n{proc.stdout}\n{proc.stderr}"
    )
    # The sidecar has not run in this test's cleaned volume: nothing verified to replicate.
    status_proc = _run("offhost", "sh", "-c", "cat /dumps/last-copy-status.json 2>/dev/null")
    if status_proc.returncode == 0:
        status = json.loads(status_proc.stdout)
        assert status.get("ok") is not True, (
            f"copy status claimed a good copy with no verified dump: {status}"
        )
