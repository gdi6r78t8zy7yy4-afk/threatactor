"""Shared real-service test helpers (Postgres via alembic + env parsing).

Used by the integration-tier suites (migrations, auth, authz). Each suite gets its own
throwaway database so parallel-ish module runs never collide with dev data.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import asyncpg

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent


def env_file_value(name: str) -> str:
    # CI/containers set these directly; local dev falls back to the gitignored repo-root .env.
    from_env = os.environ.get(name)
    if from_env is not None:  # empty string is a valid value (CI runs redis unauthenticated)
        return from_env
    for line in (REPO_ROOT / ".env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise KeyError(f"{name} missing from repo-root .env")


def pg_params(db: str) -> dict[str, object]:
    return {
        "user": env_file_value("POSTGRES_USER"),
        "password": env_file_value("POSTGRES_PASSWORD"),
        "host": "127.0.0.1",
        "port": int(env_file_value("POSTGRES_PORT")),
        "database": db,
    }


def dsn(db: str) -> str:
    p = pg_params(db)
    return f"postgresql+asyncpg://{p['user']}:{p['password']}@{p['host']}:{p['port']}/{db}"


def compose_stack_running(compose_env: dict[str, str]) -> bool:
    """True when the target compose project has a RUNNING postgres service.

    The backup-drill and backup-sidecar suites drive REAL containers (pg_dump/psql via
    `compose exec`, the backups container via `compose run`) against a REAL compose
    stack — the dev stack locally, threatactors-test under `make ci`. GitHub Actions
    runs ephemeral SERVICE CONTAINERS instead: no compose project exists there, so
    `PGHOST=postgres` cannot resolve and those suites cannot run remotely. They skip
    with a reason instead of failing (KI-026) and still run in every local `make ci`
    integration tier — the project's single source of gate truth.
    """
    try:
        proc = subprocess.run(
            ["docker", "compose", "ps", "--services"],
            cwd=REPO_ROOT,
            env={**os.environ, **compose_env},
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    return "postgres" in proc.stdout.split()


def run_alembic(*args: str, db: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = dsn(db)
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )



def skip_without_dns(host: str, timeout: float = 5.0) -> None:
    """Skip a live-smoke test when outbound DNS is unavailable (dev laptop / restricted CI).

    A reachable-but-wrong upstream still FAILS the smoke — only total absence of network
    resolution skips, so CI with normal egress always exercises the real feed.
    """
    import socket

    import pytest

    try:
        socket.setdefaulttimeout(timeout)
        socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        pytest.skip(f"no outbound DNS for {host} — live smoke needs network egress")



def skip_on_unavailable(fn):  # type: ignore[no-untyped-def]
    """Run async fn(); translate connection-level failure into a skip (egress flakiness).

    Data-correctness assertions still FAIL — only unreachable upstreams skip, so CI with
    stable egress fully exercises the feed. Usage: await skip_on_unavailable(run)
    """
    import pytest

    from app.connectors.errors import ConnectorUnavailableError

    async def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
        try:
            return await fn(*args, **kwargs)
        except (ConnectorUnavailableError, TimeoutError, OSError) as exc:
            pytest.skip(f"upstream unreachable from this network: {exc}")

    return wrapper


def fresh_database(
    db: str, seed: Callable[[str], None] | None = None
) -> Iterator[str]:
    """Module-scoped fixture body: recreate `db`, migrate to head, yield, drop."""
    import asyncio

    async def create() -> None:
        conn = await asyncpg.connect(**pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE datname='{db}' AND pid <> pg_backend_pid()"
            )
            await conn.execute(f"DROP DATABASE IF EXISTS {db}")
            await conn.execute(f"CREATE DATABASE {db}")
        finally:
            await conn.close()

    async def drop() -> None:
        conn = await asyncpg.connect(**pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(f"DROP DATABASE IF EXISTS {db}")
        finally:
            await conn.close()

    asyncio.run(create())
    up = run_alembic("upgrade", "head", db=db)
    assert up.returncode == 0, f"migrate failed: {up.stderr}"
    if seed is not None:
        seed(db)
    yield db
    asyncio.run(drop())


def seed_users(db: str, users: list[tuple[str, str, str, str]]) -> None:
    """Create users via the app's own hashing service. users = (email, pw, role, clearance)."""
    import json

    env = os.environ.copy()
    env["DATABASE_URL"] = dsn(db)
    script = f"""
import asyncio, json
from sqlalchemy.ext.asyncio import create_async_engine
from app.services.auth_service import create_user
async def main():
    engine = create_async_engine({dsn(db)!r})
    for email, pw, role, clearance in json.loads({json.dumps(users)!r}):
        await create_user(engine, email, pw, role=role, clearance=clearance)
    await engine.dispose()
asyncio.run(main())
"""
    proc = subprocess.run(
        [sys.executable, "-c", script], cwd=BACKEND_ROOT, env=env,
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"seed failed: {proc.stderr}"
