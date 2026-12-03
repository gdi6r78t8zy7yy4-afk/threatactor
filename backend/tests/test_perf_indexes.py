"""P7-02 performance indexes + pagination caps — integration tier.

Index existence is asserted against the live catalog after `alembic upgrade head`, so a
migration that silently drops one of these fails CI rather than degrading quietly in prod.
The cap probes pin "every list endpoint refuses limit > cap" — unbounded LIMITs are a DoS
vector and an OOM vector, not just a perf concern.

Before/after EXPLAIN evidence lives in docs/PERFORMANCE.md (scripts/perf_explain.py).
"""

from __future__ import annotations

from collections.abc import Iterator

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, run_alembic, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_perf"

USERS: list[tuple[str, str, str, str]] = [
    ("perf-analyst@acme.example", "Perf-Analyst-Pw1!", "analyst", "AMBER"),
]

# index name -> (table, substring that must appear in the definition)
EXPECTED_INDEXES: dict[str, tuple[str, str]] = {
    # timeline + campaign-side joins read actor_campaign by campaign — only actor_id was indexed
    "ix_actor_campaign_campaign": ("actor_campaign", "campaign_id"),
    # targeting aggregation groups/filters by (kind, value); sector EXISTS probes the same pair
    "ix_actor_target_kind_value": ("actor_target", "target_kind, value"),
    # vuln overview orders date_added DESC, cve_id ASC — index must match to avoid a sort
    "ix_known_vulnerability_date_added": ("known_vulnerability", "date_added"),
    # actor search is ILIKE '%q%' on name; aliases already had gin_trgm, the primary column did not
    "ix_threat_actor_name_trgm": ("threat_actor", "gin_trgm_ops"),
}


@pytest.fixture(scope="module")
def perf_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _perf_env(monkeypatch: pytest.MonkeyPatch, perf_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(perf_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/20",
    )


@pytest.fixture(scope="module")
def migrated(perf_db: str) -> str:
    proc = run_alembic("upgrade", "head", db=perf_db)
    assert proc.returncode == 0, proc.stderr[-800:]
    return perf_db


async def _catalog(db: str) -> dict[str, tuple[str, str]]:
    conn = await asyncpg.connect(**{  # type: ignore[arg-type]
        "host": "127.0.0.1",
        "port": int(env_file_value("POSTGRES_PORT")),
        "user": env_file_value("POSTGRES_USER"),
        "password": env_file_value("POSTGRES_PASSWORD"),
        "database": db,
    })
    try:
        rows = await conn.fetch(
            "SELECT indexname, tablename, indexdef FROM pg_indexes WHERE schemaname='public'"
        )
        return {r["indexname"]: (r["tablename"], r["indexdef"]) for r in rows}
    finally:
        await conn.close()


async def test_perf_indexes_exist_after_upgrade_head(migrated: str) -> None:
    catalog = await _catalog(migrated)
    missing = [name for name in EXPECTED_INDEXES if name not in catalog]
    assert not missing, f"indexes missing from live catalog: {missing}"
    for name, (table, needle) in EXPECTED_INDEXES.items():
        actual_table, definition = catalog[name]
        assert actual_table == table, f"{name} on wrong table {actual_table}"
        assert needle in definition, f"{name}: {needle!r} not in {definition}"


# ------------------------------------------------------------------ pagination caps (probe)

CAPPED_ENDPOINTS = [
    ("/api/v1/actors", 101),           # le=100
    ("/api/v1/campaigns", 501),        # le=500
    ("/api/v1/reports", 201),          # le=200
    ("/api/v1/vulnerabilities", 201),  # le=200
    ("/api/v1/relationships", 501),    # le=500
]


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def test_every_list_endpoint_refuses_limit_over_cap(app) -> None:  # type: ignore[no-untyped-def]
    """Unbounded pagination must be impossible at the boundary, not merely discouraged."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://perf.test") as ac:
        login = await ac.post(
            "/api/v1/auth/login",
            json={"email": "perf-analyst@acme.example", "password": "Perf-Analyst-Pw1!"},
        )
        assert login.status_code == 200, login.text
        cookies: dict[str, str] = {}
        for raw in login.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()

        for url, over_cap in CAPPED_ENDPOINTS:
            r = await ac.get(url, params={"limit": over_cap}, cookies=cookies)
            assert r.status_code == 422, f"{url}?limit={over_cap} → {r.status_code}: {r.text[:150]}"
