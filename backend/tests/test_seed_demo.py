"""P7-04 demo seeder — integration tier.

A fresh clone must end up with a *browsable* system, not an empty schema: the clean-clone
verification runs `scripts/seed_demo.py` and then checks healthz. This suite pins the
seeder itself against a fresh migrated DB: it creates one user per role plus demo
content, is idempotent (re-run must not duplicate), and refuses to run against
production — demo credentials in prod would be a vulnerability, not a convenience.

Dockerfile contract test lives here too: `make migrate` was broken for the whole of
P1–P7 (image lacked alembic.ini/migrations) because nothing pinned image contents;
the clean-clone run caught it. Never again silently.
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
from db_utils import dsn, fresh_database, pg_params

pytestmark = pytest.mark.integration

DB = "threatactors_seeddemo"
BACKEND_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = BACKEND_ROOT / "scripts" / "seed_demo.py"
DOCKERFILE = BACKEND_ROOT / "Dockerfile"


def _run_seeder(db: str, environment: str = "local") -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = dsn(db)
    env["ENVIRONMENT"] = environment
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=BACKEND_ROOT, env=env, capture_output=True, text=True, timeout=180,
    )


@pytest.fixture(scope="module")
def seed_db() -> Iterator[str]:
    yield from fresh_database(DB)


def _counts(db: str) -> dict[str, int]:
    async def run() -> dict[str, int]:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            out: dict[str, int] = {}
            for t in ("users", "threat_actor", "actor_alias", "actor_target",
                      "campaign", "actor_campaign", "relationship"):
                out[t] = await conn.fetchval(f"SELECT count(*) FROM {t}")
            roles = await conn.fetch(
                "SELECT role, count(*) c FROM users GROUP BY role")
            out["roles"] = len({r["role"] for r in roles})  # type: ignore[assignment]
            return out
        finally:
            await conn.close()

    return asyncio.run(run())


def test_seeder_populates_demo_content(seed_db: str) -> None:
    proc = _run_seeder(seed_db)
    assert proc.returncode == 0, f"seeder failed:\n{proc.stdout}\n{proc.stderr}"
    c = _counts(seed_db)
    assert c["users"] >= 3 and c["roles"] == 3, "need one demo user per role"
    assert c["threat_actor"] >= 4
    assert c["actor_alias"] >= 1 and c["actor_target"] >= 2
    assert c["campaign"] >= 2 and c["actor_campaign"] >= 2
    assert c["relationship"] >= 3


def test_seeder_is_idempotent(seed_db: str) -> None:
    """Re-run must be a no-op — operators will run it twice, that's what demos do."""
    before = _counts(seed_db)
    proc = _run_seeder(seed_db)
    assert proc.returncode == 0, f"second run failed:\n{proc.stderr}"
    after = _counts(seed_db)
    assert before == after, f"re-run duplicated rows: {before} -> {after}"


def test_seeder_refuses_production_environment(seed_db: str) -> None:
    """ENVIRONMENT=production must abort non-zero BEFORE writing anything."""
    before = _counts(seed_db)
    proc = _run_seeder(seed_db, environment="production")
    assert proc.returncode != 0, "seeder wrote demo data into a production-labelled DB!"
    assert _counts(seed_db) == before


def test_demo_emails_pass_api_validation() -> None:
    """Seeder-created users must be loginable through the API boundary.

    LoginRequest validates EmailStr, which rejects special-use TLDs (.local/.test):
    a seeder writing such emails produces a system that looks seeded but cannot be
    logged into — exactly what the clean-clone probe caught on first run.
    """
    import sys

    sys.path.insert(0, str(BACKEND_ROOT / "scripts"))
    from pydantic import EmailStr, TypeAdapter
    from seed_demo import USERS

    ta = TypeAdapter(EmailStr)
    for email, _, _ in USERS:  # noqa: F402
        ta.validate_python(email)


def test_dockerfile_ships_migration_and_script_assets() -> None:
    """Pinned contract: the image must contain alembic.ini, migrations/ and scripts/.

    Without these `make migrate` (compose exec api alembic upgrade head) fails with
    'No script_location key' — which it did for every phase until P7-04 clean-clone.
    """
    text = DOCKERFILE.read_text()
    assert "COPY" in text
    for asset in ("alembic.ini", "migrations", "scripts"):
        copy_lines = [ln for ln in text.splitlines() if ln.startswith("COPY")]
        assert any(asset in ln for ln in copy_lines), (
            f"Dockerfile must COPY {asset} into the image — compose-side migrate/seed breaks"
        )
