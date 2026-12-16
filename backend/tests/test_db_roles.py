"""P9-03 (ADR-028 decision 6, closes KI-003): least-privilege DB roles — SQL-level proof.

Integration tier against real Postgres. The module database is migrated to head as the
OWNER role (superuser), which runs migration 0025: it creates cti_api / cti_worker /
cti_migrate (LOGIN, never superuser/createdb/createrole/replication), grants the exact
DML surface, transfers relation ownership to cti_migrate, and sets default privileges so
future migration-created tables stay readable by the service roles.

The acceptance proof is PostgreSQL itself: connecting AS each role, the denied
operations must fail with SQLSTATE 42501 (insufficient_privilege) — not connection
errors, not app-layer checks. The owner/superuser connections here (db_utils) stay
superuser by design: the integration tier's fixture plumbing is not the enforcement
surface (TEST_STRATEGY); this file is.

Role names and password env-var names are hardcoded on purpose — they are the contract
under test, pinned independently of app.core.db_roles.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

import asyncpg
import pytest
from db_utils import env_file_value, fresh_database, pg_params, run_alembic

# The serial-pin test below exercises the PRODUCTION transfer/restore SQL (the exact
# statements migration 0025 and scripts/bootstrap_db_roles.py emit) — hence importing
# the builder here; the unit tier pins its shape, this tier pins its behaviour against
# real Postgres.
from app.core import db_roles

pytestmark = pytest.mark.integration

DB = "threatactors_p903_roles"

ROLE_API = "cti_api"
ROLE_WORKER = "cti_worker"
ROLE_MIGRATE = "cti_migrate"
ALL_ROLES = (ROLE_API, ROLE_WORKER, ROLE_MIGRATE)
PASSWORD_ENV_VAR = {
    ROLE_API: "CTI_API_DB_PASSWORD",
    ROLE_WORKER: "CTI_WORKER_DB_PASSWORD",
    ROLE_MIGRATE: "CTI_MIGRATE_DB_PASSWORD",
}

PRIVILEGE_DENIED = "42501"  # insufficient_privilege


@pytest.fixture(scope="module")
def roles_db() -> Iterator[str]:
    """Fresh DB migrated to head as the owner role — migration 0025 bootstraps the roles."""
    yield from fresh_database(DB)


async def _connect_as(role: str, db: str) -> asyncpg.Connection:
    return await asyncpg.connect(
        user=role,
        password=env_file_value(PASSWORD_ENV_VAR[role]),
        host="127.0.0.1",
        port=int(env_file_value("POSTGRES_PORT")),
        database=db,
    )


async def _connect_owner(db: str) -> asyncpg.Connection:
    return await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]


async def _denied(coro) -> str:  # type: ignore[no-untyped-def]
    """Await a role operation expected to be refused; return the SQLSTATE."""
    with pytest.raises(asyncpg.PostgresError) as exc_info:
        await coro
    err = exc_info.value
    assert err.sqlstate == PRIVILEGE_DENIED, (
        f"expected {PRIVILEGE_DENIED} (insufficient_privilege), got {err.sqlstate}: {err}"
    )
    return err.sqlstate


# --- role existence + attributes ------------------------------------------------------


async def test_three_roles_exist_as_least_privilege_logins(roles_db: str) -> None:
    conn = await _connect_owner("postgres")
    try:
        rows = await conn.fetch(
            "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication "
            "FROM pg_roles WHERE rolname = ANY($1::text[])",
            list(ALL_ROLES),
        )
    finally:
        await conn.close()
    assert {r["rolname"] for r in rows} == set(ALL_ROLES)
    for r in rows:
        # Drills/CREATEDB trade-off (ADR-028 decision 6): NO service role may create
        # databases — drills run under the owner role in a maintenance context.
        assert r["rolcanlogin"] is True
        assert r["rolsuper"] is False
        assert r["rolcreatedb"] is False
        assert r["rolcreaterole"] is False
        assert r["rolreplication"] is False


# --- cti_api: full DML surface, zero DDL/TRUNCATE --------------------------------------


@pytest.fixture(scope="module", autouse=True)
def _probe_table(roles_db: str) -> Iterator[None]:
    """One probe table owned by the owner role for the whole module."""

    async def setup() -> None:
        conn = await _connect_owner(roles_db)
        try:
            await conn.execute("CREATE TABLE p903_probe (id integer PRIMARY KEY, note text)")
        finally:
            await conn.close()

    asyncio.run(setup())
    yield


async def test_cti_api_full_dml_surface(roles_db: str) -> None:
    conn = await _connect_as(ROLE_API, roles_db)
    try:
        await conn.execute("INSERT INTO p903_probe (id, note) VALUES (1, 'inserted')")
        row = await conn.fetchrow("SELECT note FROM p903_probe WHERE id = 1")
        assert row["note"] == "inserted"
        await conn.execute("UPDATE p903_probe SET note = 'updated' WHERE id = 1")
        row = await conn.fetchrow("SELECT note FROM p903_probe WHERE id = 1")
        assert row["note"] == "updated"
        await conn.execute("DELETE FROM p903_probe WHERE id = 1")
        row = await conn.fetchrow("SELECT count(*) AS n FROM p903_probe")
        assert row["n"] == 0
    finally:
        await conn.close()


async def test_cti_api_ddl_and_truncate_denied(roles_db: str) -> None:
    conn = await _connect_as(ROLE_API, roles_db)
    try:
        await _denied(conn.execute("CREATE TABLE p903_api_ddl (x integer)"))
        await _denied(conn.execute("DROP TABLE p903_probe"))
        await _denied(conn.execute("TRUNCATE p903_probe"))
        await _denied(conn.execute("ALTER TABLE p903_probe ADD COLUMN y integer"))
        await _denied(conn.execute("CREATE SCHEMA p903_api_schema"))
        # Nothing above may have partially landed.
        rows = await conn.fetch(
            "SELECT 1 FROM information_schema.tables WHERE table_name = 'p903_api_ddl'"
        )
        assert not rows
    finally:
        await conn.close()


async def test_cti_api_cannot_create_partitions(roles_db: str) -> None:
    """ensure_future_partitions is SECURITY DEFINER owned by cti_migrate with EXECUTE
    narrowed to worker/migrate — the api role is refused at the FUNCTION gate (42501).
    240 months reaches well past anything the worker test creates, so this holds
    regardless of test order."""
    conn = await _connect_as(ROLE_API, roles_db)
    try:
        await _denied(conn.execute("SELECT ensure_future_partitions(240)"))
    finally:
        await conn.close()


# --- cti_worker: DML + partition maintenance, NO DDL/DROP/TRUNCATE/ALTER ----------------


async def test_cti_worker_full_dml_surface(roles_db: str) -> None:
    conn = await _connect_as(ROLE_WORKER, roles_db)
    try:
        await conn.execute("INSERT INTO p903_probe (id, note) VALUES (2, 'worker')")
        row = await conn.fetchrow("SELECT note FROM p903_probe WHERE id = 2")
        assert row["note"] == "worker"
        await conn.execute("UPDATE p903_probe SET note = 'w2' WHERE id = 2")
        await conn.execute("DELETE FROM p903_probe WHERE id = 2")
    finally:
        await conn.close()


async def test_cti_worker_cannot_drop_truncate_or_alter(roles_db: str) -> None:
    conn = await _connect_as(ROLE_WORKER, roles_db)
    try:
        await conn.execute("INSERT INTO p903_probe (id, note) VALUES (3, 'x')")
        await _denied(conn.execute("DROP TABLE p903_probe"))
        await _denied(conn.execute("TRUNCATE p903_probe"))
        await _denied(conn.execute("ALTER TABLE p903_probe ADD COLUMN z integer"))
        # QA review 15 F-03-02 (scope change, tightened): the worker's CREATE on schema
        # public was proven unnecessary — the partition cron goes through the SECURITY
        # DEFINER ensure_future_partitions (runs as cti_migrate, which holds CREATE).
        # The worker now gets the same 42501 as cti_api (see the dedicated pin below).
        await _denied(conn.execute("CREATE TABLE p903_worker_probe (x integer)"))
        # Nothing above may have partially landed.
        rows = await conn.fetch(
            "SELECT 1 FROM information_schema.tables WHERE table_name = 'p903_worker_probe'"
        )
        assert not rows
    finally:
        await conn.close()


async def test_cti_worker_cannot_create_tables_in_public(roles_db: str) -> None:
    """QA review 15 F-03-02 pin: as cti_worker, CREATE TABLE public.<x> must fail
    42501. Pre-fix this SUCCEEDED (the worker held GRANT CREATE ON SCHEMA public) —
    that grant was headroom, not necessity: the daily partition cron calls
    ensure_future_partitions, a SECURITY DEFINER function owned by cti_migrate (the
    parent tables' owner), so the worker never needs schema CREATE itself. The
    partition-maintenance proof is test_worker_partition_maintenance_works_under_
    restricted_role below — it keeps passing through the DEFINER path."""
    conn = await _connect_as(ROLE_WORKER, roles_db)
    try:
        await _denied(conn.execute("CREATE TABLE public.p903_worker_ddl_pin (x integer)"))
    finally:
        await conn.close()


async def test_worker_partition_maintenance_works_under_restricted_role(roles_db: str) -> None:
    """The daily arq cron (maintain_partitions) must keep working as cti_worker.
    CREATE TABLE ... PARTITION OF requires the PARENT's owner, so 0025 makes
    ensure_future_partitions SECURITY DEFINER owned by cti_migrate (which owns
    audit_log/collection_run) with EXECUTE granted to the worker — the cron's real
    code path, proven under the restricted role."""
    conn = await _connect_as(ROLE_WORKER, roles_db)
    try:
        await conn.execute("SELECT ensure_future_partitions(60)")
        rows = await conn.fetch(
            "SELECT relname FROM pg_class WHERE relname ~ '^audit_log_\\d{4}_\\d{2}$'"
        )
        names = {r["relname"] for r in rows}
        # 60 months ahead must reach past the fixed 2027-12 window.
        assert any(n > "audit_log_2028" for n in names), f"no post-window partitions: {names}"
    finally:
        await conn.close()


# --- cti_migrate: owns alembic DDL -------------------------------------------------------


async def test_cti_migrate_owns_platform_tables_and_ddl(roles_db: str) -> None:
    conn = await _connect_owner(roles_db)
    try:
        owner = await conn.fetchval(
            "SELECT t.tableowner FROM pg_tables t "
            "JOIN pg_namespace n ON n.oid = t.schemaname::regnamespace "
            "WHERE t.tablename = 'threat_actor'"
        )
        # Enums ride along: ALTER TYPE ... ADD VALUE is an established migration
        # pattern here (0024), so cti_migrate must own them for future migrations.
        enum_owner = await conn.fetchval(
            "SELECT pg_get_userbyid(t.typowner) FROM pg_type t "
            "JOIN pg_namespace n ON n.oid = t.typnamespace "
            "WHERE n.nspname = 'public' AND t.typname = 'run_status'"
        )
        # App functions too (the users.updated_at trigger function — a future
        # migration replacing one needs ownership). Extension members excluded.
        func_owner = await conn.fetchval(
            "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public' AND p.proname = 'set_row_updated_at'"
        )
    finally:
        await conn.close()
    assert owner == ROLE_MIGRATE, f"threat_actor owned by {owner!r}, expected {ROLE_MIGRATE!r}"
    assert enum_owner == ROLE_MIGRATE, f"run_status owned by {enum_owner!r}"
    assert func_owner == ROLE_MIGRATE, f"set_row_updated_at owned by {func_owner!r}"

    conn = await _connect_as(ROLE_MIGRATE, roles_db)
    try:
        await conn.execute("CREATE TABLE p903_mig (x integer)")
        await conn.execute("ALTER TABLE p903_mig ADD COLUMN y integer")
        await conn.execute("CREATE INDEX p903_mig_idx ON p903_mig (x)")
        # Owner-level power on a real platform table (module DB is throwaway). CASCADE:
        # threat_actor is FK-referenced (actor_alias etc.) — TRUNCATE alone is refused
        # for ANY role; the ownership proof is that cti_migrate may run it at all.
        await conn.execute("TRUNCATE threat_actor CASCADE")
        await conn.execute("DROP TABLE p903_mig")
    finally:
        await conn.close()


async def test_future_migration_tables_stay_readable_by_api(roles_db: str) -> None:
    """Default privileges: a table created by a FUTURE migration running as cti_migrate
    must be readable by cti_api without hand-grants — otherwise the next schema change
    silently breaks the app (the P1→P4 silent-breakage class of failure)."""
    conn = await _connect_as(ROLE_MIGRATE, roles_db)
    try:
        await conn.execute("CREATE TABLE p903_future (x integer)")
        await conn.execute("INSERT INTO p903_future VALUES (1)")
    finally:
        await conn.close()
    conn = await _connect_as(ROLE_API, roles_db)
    try:
        row = await conn.fetchrow("SELECT count(*) AS n FROM p903_future")
        assert row["n"] == 1
    finally:
        await conn.close()


# --- catalog-level grant audit ------------------------------------------------------------


async def test_grant_surface_matches_contract_in_catalog(roles_db: str) -> None:
    conn = await _connect_owner(roles_db)
    try:
        for op in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            ok = await conn.fetchval(
                "SELECT has_table_privilege('cti_api', 'p903_probe', $1)", op
            )
            assert ok is True, f"cti_api missing {op} on p903_probe"
        refused = await conn.fetchval(
            "SELECT has_table_privilege('cti_api', 'p903_probe', 'TRUNCATE')"
        )
        assert refused is False, "cti_api must NOT hold TRUNCATE"
        for role in ALL_ROLES:
            # QA review 15 F-03-02 (scope change, tightened): schema CREATE is now
            # cti_migrate-ONLY — the worker's legacy grant was proven unnecessary
            # (partition cron runs through the SECURITY DEFINER function as
            # cti_migrate) and is revoked; cti_api never had it.
            expected = role == ROLE_MIGRATE
            assert await conn.fetchval(
                "SELECT has_schema_privilege($1, 'public', 'CREATE')", role
            ) is expected, f"schema CREATE mismatch for {role}"
    finally:
        await conn.close()


# --- F-03-01 pin: serial-column sequences must not abort transfer/restore ----------------


async def test_serial_column_table_survives_ownership_transfer_and_restore(
    roles_db: str,
) -> None:
    """QA review 15 F-03-01: a SERIAL column's sequence is a pg_depend deptype 'a'
    (auto) dependency — the ownership exclusion must skip it exactly like identity
    sequences ('i'). Pre-fix the transfer DO block aborted mid-run with
    FeatureNotSupportedError ("cannot change owner of sequence ... linked to table"),
    exit 1 + partial state, deterministically on every re-run. Post-fix the sequence
    is SKIPPED (linked sequences follow their table) and no partial state remains.
    Exercises the transfer AND the restore (downgrade) counterpart — both consume the
    same _linked_sequence_exclusion helper."""
    conn = await _connect_owner(roles_db)
    try:
        await conn.execute("DROP TABLE IF EXISTS p903_serial_pin")
        await conn.execute(
            "CREATE TABLE p903_serial_pin (id serial PRIMARY KEY, name text)"
        )
        seq = "p903_serial_pin_id_seq"
        linked_before = await conn.fetchval(
            "SELECT count(*) FROM pg_depend d "
            "JOIN pg_class c ON c.oid = d.objid "
            "WHERE c.relname = $1 AND d.deptype = 'a'",
            seq,
        )
        assert linked_before == 1, "serial sequence is not an 'a' dependency — probe stale"
        # Pre-fix this raises asyncpg.PostgresError (feature_not_supported 0A000):
        # the sequence slips the 'i'-only filter and PG refuses to re-own it.
        await conn.execute(db_roles.ownership_transfer_sql())
        table_owner_after_transfer = await conn.fetchval(
            "SELECT pg_get_userbyid(c.relowner) FROM pg_class c "
            "WHERE c.relname = 'p903_serial_pin'"
        )
        seq_owner_after_transfer = await conn.fetchval(
            "SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.relname = $1", seq
        )
        seq_link_after_transfer = await conn.fetchval(
            "SELECT count(*) FROM pg_depend d "
            "JOIN pg_class c ON c.oid = d.objid "
            "WHERE c.relname = $1 AND d.deptype = 'a'",
            seq,
        )
        # Downgrade counterpart — the same exclusion feeds ownership_restore_sql.
        await conn.execute(db_roles.ownership_restore_sql())
        table_owner_after_restore = await conn.fetchval(
            "SELECT pg_get_userbyid(c.relowner) FROM pg_class c "
            "WHERE c.relname = 'p903_serial_pin'"
        )
        seq_owner_after_restore = await conn.fetchval(
            "SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.relname = $1", seq
        )
        await conn.execute("DROP TABLE p903_serial_pin")
    finally:
        await conn.close()

    owner_role = env_file_value("POSTGRES_USER")
    # Transfer completed (no abort): table moved to cti_migrate, the serial's sequence
    # was SKIPPED and FOLLOWS its table (owner follows automatically — verified
    # empirically by QA review 15 on postgres:16).
    assert table_owner_after_transfer == ROLE_MIGRATE, table_owner_after_transfer
    assert seq_owner_after_transfer == ROLE_MIGRATE, seq_owner_after_transfer
    # The sequence is STILL linked to its table (deptype 'a' intact) — excluded, not moved.
    assert seq_link_after_transfer == 1, seq_link_after_transfer
    # Restore completed: everything handed back to the running (owner) role.
    assert table_owner_after_restore == owner_role, table_owner_after_restore
    assert seq_owner_after_restore == owner_role, seq_owner_after_restore


# --- migration contract (P1-03 convention) applied to 0025 ------------------------------


def test_0025_downgrade_drops_roles_and_upgrade_restores_them(roles_db: str) -> None:
    """0025 round-trip: downgrade drops the roles (guarded), re-upgrade restores them,
    and per-database state survives untouched (cluster-level roles vs per-DB grants).
    Runs LAST in the module — it drops the roles cluster-wide; later integration modules
    re-create them via their own fresh_database migrations (the guards make that safe)."""

    async def seed_survivor() -> None:
        conn = await _connect_as(ROLE_API, roles_db)
        try:
            await conn.execute("INSERT INTO p903_probe (id, note) VALUES (99, 'survivor')")
        finally:
            await conn.close()

    async def connect_as_api() -> None:
        await _connect_as(ROLE_API, roles_db)

    async def verify_survivor() -> None:
        conn = await _connect_as(ROLE_API, roles_db)
        try:
            row = await conn.fetchrow("SELECT note FROM p903_probe WHERE id = 99")
            assert row["note"] == "survivor", "per-DB state corrupted by the round-trip"
        finally:
            await conn.close()

    asyncio.run(seed_survivor())
    down = run_alembic("downgrade", "0024_run_status_queued", db=roles_db)
    assert down.returncode == 0, f"0025 downgrade failed:\n{down.stderr}"
    # Roles dropped → connecting as cti_api must now fail outright.
    with pytest.raises(asyncpg.PostgresError):
        asyncio.run(connect_as_api())
    up = run_alembic("upgrade", "head", db=roles_db)
    assert up.returncode == 0, f"re-upgrade failed:\n{up.stderr}"
    # Roles restored with the full surface + the survivor row intact.
    asyncio.run(verify_survivor())
