"""P9-03 (ADR-028 decision 6): unit-tier contract for the DB-role SQL builder.

The builder (app.core.db_roles) is the SINGLE SOURCE OF TRUTH for the least-privilege
role DDL/grants shared by migration 0025 and scripts/bootstrap_db_roles.py. These tests
pin the contract WITHOUT a database: idempotent guards, exact grant surface (DML only —
never TRUNCATE/DDL to the service roles), least-privilege role attributes, password
validation (passwords are interpolated into SQL literals — hostile characters must be
rejected), and the downgrade ordering (ownership restored BEFORE any DROP ROLE, since
PostgreSQL refuses to drop a role that owns objects).
"""

from __future__ import annotations

import pytest

from app.core import db_roles


# --- password validation ----------------------------------------------------------


@pytest.mark.parametrize("bad", ["abc'def", "a b", "a;b", "a\\b", "", "p'w"])
def test_role_password_rejects_sql_hostile_or_empty_values(bad: str) -> None:
    for role in db_roles.ALL_ROLES:
        with pytest.raises(ValueError, match=db_roles.PASSWORD_ENV_VAR[role]):
            db_roles.validate_role_password(role, bad)


@pytest.mark.parametrize("good", ["a" * 64, "0123456789abcdef", "AbC-_+/=.x9"])
def test_role_password_accepts_url_safe_values(good: str) -> None:
    for role in db_roles.ALL_ROLES:
        db_roles.validate_role_password(role, good)  # must not raise


# --- role creation ------------------------------------------------------------------


def test_create_role_sql_is_idempotent_and_least_privilege() -> None:
    sql = db_roles.create_role_sql(db_roles.ROLE_API, "x" * 32)
    # Idempotency: guard both ways — pre-check AND exception handler (concurrent first runs).
    assert "IF NOT EXISTS" in sql
    assert "EXCEPTION" in sql and "duplicate_object" in sql
    # Least privilege at the ROLE level (drill CREATEDB trade-off: nobody but the owner
    # gets CREATEDB — drills run under the owner role in a maintenance context).
    for attr in ("LOGIN", "NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION"):
        assert attr in sql
    assert db_roles.ROLE_API in sql
    assert "'" + "x" * 32 + "'" in sql  # password interpolated as a quoted literal


def test_every_role_has_a_create_statement_and_env_var_name() -> None:
    assert set(db_roles.PASSWORD_ENV_VAR) == set(db_roles.ALL_ROLES)
    for role in db_roles.ALL_ROLES:
        var = db_roles.PASSWORD_ENV_VAR[role]
        assert var.startswith("CTI_") and var.endswith("_DB_PASSWORD")
        assert role in db_roles.create_role_sql(role, "y" * 32)


# --- grant surface ------------------------------------------------------------------


def _joined(stmts: list[str]) -> str:
    return "\n".join(stmts).lower()


def test_grants_cover_dml_surface_for_service_roles() -> None:
    joined = _joined(db_roles.grant_statements())
    for role in (db_roles.ROLE_API, db_roles.ROLE_WORKER):
        assert f"select, insert, update, delete on all tables in schema public to {role}" in joined
        assert f"usage, select on all sequences in schema public to {role}" in joined
    # The worker's daily partition-maintenance cron calls ensure_future_partitions —
    # a SECURITY INVOKER function that CREATEs TABLE ... PARTITION OF — so the worker
    # needs CREATE on the schema. That is its ONLY extra surface (still no DROP/TRUNCATE).
    assert f"create on schema public to {db_roles.ROLE_WORKER}" in joined
    assert f"create on schema public to {db_roles.ROLE_MIGRATE}" in joined


def test_grants_never_include_truncate_or_ddl_to_service_roles() -> None:
    joined = _joined(db_roles.grant_statements())
    assert "truncate" not in joined
    # cti_api must NOT be able to create anything in the schema (no DDL surface at all).
    assert f"create on schema public to {db_roles.ROLE_API};" not in joined
    assert f"to {db_roles.ROLE_API};" in joined or f" to {db_roles.ROLE_API}" in joined


def test_default_privileges_keep_future_migration_tables_readable() -> None:
    joined = _joined(db_roles.default_privileges_sql(db_roles.ROLE_MIGRATE))
    assert f"for role {db_roles.ROLE_MIGRATE} in schema public" in joined
    assert "on tables to" in joined
    for role in (db_roles.ROLE_API, db_roles.ROLE_WORKER):
        assert role in joined
    assert "on sequences to" in joined
    assert "truncate" not in joined


# --- ownership transfer ---------------------------------------------------------------


def test_ownership_transfer_moves_public_relations_to_cti_migrate() -> None:
    sql = db_roles.ownership_transfer_sql()
    assert f"owner to {db_roles.ROLE_MIGRATE}" in sql
    # Iterates the catalog (tables, partitions, sequences) and skips what is already owned.
    assert "pg_class" in sql and "pg_namespace" in sql
    assert db_roles.ROLE_MIGRATE in sql  # the already-owned skip check


def test_ownership_restore_targets_current_user_for_downgrade() -> None:
    sql = db_roles.ownership_restore_sql()
    assert "owner to current_user" in sql.lower()
    for role in db_roles.ALL_ROLES:
        assert role in sql


# --- downgrade ordering + guards ------------------------------------------------------


def test_drop_role_is_guarded() -> None:
    sql = db_roles.drop_role_sql(db_roles.ROLE_API)
    assert "IF EXISTS" in sql or "IF NOT EXISTS" in sql  # pre-check
    assert "EXCEPTION" in sql and "undefined_object" in sql


def test_downgrade_restores_ownership_before_dropping_roles() -> None:
    """PostgreSQL refuses DROP ROLE while the role owns objects — ordering is load-bearing."""
    statements = (
        db_roles.revoke_statements()
        + [db_roles.ownership_restore_sql()]
        + [db_roles.drop_role_sql(r) for r in db_roles.ALL_ROLES]
    )
    restore_idx = next(
        i for i, s in enumerate(statements) if "owner to current_user" in s.lower()
    )
    drop_idxs = [i for i, s in enumerate(statements) if "drop role" in s.lower()]
    assert drop_idxs, "no DROP ROLE found in downgrade statements"
    assert all(i > restore_idx for i in drop_idxs)


def test_downgrade_revokes_every_surface_that_upgrade_grants() -> None:
    joined = _joined(db_roles.revoke_statements())
    for role in db_roles.ALL_ROLES:
        assert role in joined
    assert "all tables in schema public" in joined
    assert "all sequences in schema public" in joined
    assert "create on schema public" in joined
    assert "default privileges" in joined.lower()