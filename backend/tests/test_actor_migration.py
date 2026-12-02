"""P2-01 actor core domain migration contract (integration tier).

Asserts the `0003_actor_core` schema: tables, DB-level vocabulary enforcement, unique
constraints, NOT NULL provenance and indexes per ARCHITECTURE §4 / docs/TASKS.md P2-01.
Red-first: every assertion here must fail until the migration exists.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import asyncpg
import pytest
from db_utils import fresh_database, pg_params, run_alembic

pytestmark = pytest.mark.integration

ACTOR_DB = "threatactors_actor_test"


@pytest.fixture(scope="module")
def actor_db() -> Iterator[str]:
    with fresh_database(ACTOR_DB) as db:
        yield db


def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:
    async def run() -> list[asyncpg.Record]:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            return list(await conn.fetch(stmt, *args))
        finally:
            await conn.close()

    return asyncio.run(run())


def _exec(db: str, stmt: str, *args: Any) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            await conn.execute(stmt, *args)
        finally:
            await conn.close()

    asyncio.run(run())


def _aid(db: str, name: str = "Fancy Bear") -> Any:
    return _sql(db, "SELECT id FROM threat_actor WHERE lower(name) = lower($1)", name)[0]["id"]


ACTOR_TABLES = {
    "threat_actor",
    "actor_alias",
    "external_id",
    "actor_motivation",
    "actor_target",
    "actor_capability",
}


def test_all_actor_tables_exist(actor_db: str) -> None:
    rows = _sql(
        actor_db,
        "SELECT tablename FROM pg_tables WHERE schemaname='public'",
    )
    names = {r["tablename"] for r in rows}
    missing = ACTOR_TABLES - names
    assert not missing, f"missing tables: {sorted(missing)}"


def test_actor_name_unique_case_insensitive(actor_db: str) -> None:
    _exec(actor_db, "INSERT INTO threat_actor (name) VALUES ($1)", "Fancy Bear")
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(actor_db, "INSERT INTO threat_actor (name) VALUES ($1)", "fancy bear")


def test_alias_requires_source_provenance(actor_db: str) -> None:
    aid = _aid(actor_db)
    with pytest.raises(asyncpg.NotNullViolationError):
        _exec(
            actor_db,
            "INSERT INTO actor_alias (actor_id, alias) VALUES ($1, $2)",
            aid,
            "APT28",
        )


def test_alias_unique_per_actor(actor_db: str) -> None:
    aid = _aid(actor_db)
    ins = "INSERT INTO actor_alias (actor_id, alias, source_name) VALUES ($1, $2, $3)"
    _exec(actor_db, ins, aid, "APT28", "Mandiant 2016")
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(actor_db, ins, aid, "APT28", "Other source")


def test_external_id_unique_per_actor_scheme_value(actor_db: str) -> None:
    aid = _aid(actor_db)
    ins = "INSERT INTO external_id (actor_id, scheme, value) VALUES ($1, $2, $3)"
    _exec(actor_db, ins, aid, "mitre-attack", "G0022")
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(actor_db, ins, aid, "mitre-attack", "G0022")


def test_motivation_status_enum_rejected_at_db(actor_db: str) -> None:
    aid = _aid(actor_db)
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            actor_db,
            "INSERT INTO actor_motivation (actor_id, motivation, status) VALUES ($1, $2, $3)",
            aid,
            "espionage",
            "definitely",  # not in motivation_status vocabulary
        )


def test_target_kind_enum_rejected_at_db(actor_db: str) -> None:
    aid = _aid(actor_db)
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            actor_db,
            "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1, $2, $3)",
            aid,
            "planets",  # not in target_kind vocabulary
            "Mars",
        )


def test_capability_tier_confidence_enum_rejected(actor_db: str) -> None:
    aid = _aid(actor_db)
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            actor_db,
            "INSERT INTO actor_capability (actor_id, name, tier_confidence) VALUES ($1, $2, $3)",
            aid,
            "phishing",
            "certain",  # not in tier_confidence vocabulary
        )


def test_target_and_motivation_unique_per_actor(actor_db: str) -> None:
    aid = _aid(actor_db)
    t_ins = "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1, $2, $3)"
    m_ins = "INSERT INTO actor_motivation (actor_id, motivation, status) VALUES ($1, $2, $3)"
    _exec(actor_db, t_ins, aid, "sector", "energy")
    _exec(actor_db, m_ins, aid, "espionage", "assessed")
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(actor_db, t_ins, aid, "sector", "energy")
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(actor_db, m_ins, aid, "espionage", "confirmed")


def test_trgm_gin_index_on_alias_and_btree_external_id(actor_db: str) -> None:
    ext = _sql(actor_db, "SELECT 1 AS x FROM pg_extension WHERE extname='pg_trgm'")
    assert ext, "pg_trgm extension not created by migration"
    defs = [
        r["indexdef"]
        for r in _sql(actor_db, "SELECT indexdef FROM pg_indexes WHERE schemaname='public'")
    ]
    assert any(
        "actor_alias" in d and "gin" in d.lower() and "trgm" in d.lower() for d in defs
    ), f"no gin trgm index on actor_alias; indexes: {defs}"
    assert any(
        "external_id" in d and "btree" in d.lower() and "scheme" in d and "value" in d
        for d in defs
    ), f"no btree index covering external_id(scheme, value); indexes: {defs}"


def test_is_active_archive_flag_defaults_true(actor_db: str) -> None:
    _exec(actor_db, "INSERT INTO threat_actor (name) VALUES ($1)", "Archivable")
    row = _sql(
        actor_db,
        "SELECT is_active FROM threat_actor WHERE name=$1",
        "Archivable",
    )[0]
    assert row["is_active"] is True


def test_new_migration_preserves_existing_rows() -> None:
    """Rows created at 0002_audit survive the upgrade to head (seeded-row survival)."""
    db = "threatactors_actor_survival"

    async def _create_or_drop(*, drop_only: bool) -> None:
        conn = await asyncpg.connect(**pg_params("postgres"))  # type: ignore[arg-type]
        try:
            if not drop_only:
                await conn.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    f"WHERE datname='{db}' AND pid <> pg_backend_pid()"
                )
            await conn.execute(f"DROP DATABASE IF EXISTS {db}")
            if not drop_only:
                await conn.execute(f"CREATE DATABASE {db}")
        finally:
            await conn.close()

    asyncio.run(_create_or_drop(drop_only=False))
    try:
        up2 = run_alembic("upgrade", "0002_audit", db=db)
        assert up2.returncode == 0, up2.stderr
        _exec(
            db,
            "INSERT INTO users (email, password_hash, role, clearance_tlp) "
            "VALUES ($1, $2, 'reader', 'CLEAR')",
            "survivor@example.invalid",
            "x",
        )
        uph = run_alembic("upgrade", "head", db=db)
        assert uph.returncode == 0, uph.stderr
        rows = _sql(db, "SELECT email FROM users WHERE email=$1", "survivor@example.invalid")
        assert len(rows) == 1, "pre-existing user row lost across new migration"
    finally:
        asyncio.run(_create_or_drop(drop_only=True))
