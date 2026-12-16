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

from pathlib import Path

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
    for role in (db_roles.ROLE_API, db_roles.ROLE_WORKER, db_roles.ROLE_MIGRATE):
        assert f"select, insert, update, delete on all tables in schema public to {role}" in joined
        assert f"usage, select on all sequences in schema public to {role}" in joined


def test_schema_create_migrate_only_worker_legacy_grant_revoked() -> None:
    joined = _joined(db_roles.schema_grant_statements())
    # QA review 15 F-03-02 (tightened per orchestrator decision): the worker's CREATE
    # on schema public was proven UNNECESSARY — the partition cron goes through the
    # SECURITY DEFINER ensure_future_partitions, which runs as cti_migrate (which holds
    # schema CREATE itself; QA reproduced both directions on postgres:16). The worker
    # keeps the same DML surface as cti_api and NO schema CREATE (stricter than the
    # acceptance "no DROP" wording — deliberate hardening deviation, PM ratification).
    # The legacy grant is explicitly REVOKED so databases bootstrapped before this
    # fix converge on the next bootstrap/0025 run (REVOKE of an unheld privilege is a
    # PostgreSQL no-op, so this is idempotent).
    assert f"grant create on schema public to {db_roles.ROLE_MIGRATE}" in joined
    assert f"revoke create on schema public from {db_roles.ROLE_WORKER}" in joined
    # Nobody but the migrate role may CREATE in the schema: not the worker (F-03-02),
    # not the api (no DDL surface at all).
    assert f"grant create on schema public to {db_roles.ROLE_WORKER}" not in joined
    assert f"grant create on schema public to {db_roles.ROLE_API}" not in joined


def test_grants_never_include_truncate() -> None:
    joined = _joined(db_roles.grant_statements()) + _joined(db_roles.schema_grant_statements())
    assert "truncate" not in joined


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
    assert f"owner to {db_roles.ROLE_MIGRATE}" in sql.lower()
    # Iterates the catalog (tables, partitions, sequences) and skips what is already owned.
    assert "pg_class" in sql and "pg_namespace" in sql
    assert db_roles.ROLE_MIGRATE in sql  # the already-owned skip check
    # Linked sequences must be excluded — PG refuses to change their owner directly;
    # they follow their table automatically. BOTH deptypes matter (QA review 15
    # F-03-01): identity/OWNED-BY sequences are deptype 'i' (internal — the dev-stack
    # audit_log_id_seq discovery) and SERIAL-column sequences are deptype 'a' (auto).
    # Filtering only 'i' let serial sequences through → the DO block aborted with
    # FeatureNotSupportedError ("cannot change owner of sequence ... linked to table")
    # mid-bootstrap, leaving partial state.
    assert "pg_depend" in sql and "'i'" in sql
    assert "deptype in ('i', 'a')" in sql.lower()
    # The restore (downgrade) path shares the SAME exclusion — one source of truth.
    restore = db_roles.ownership_restore_sql()
    assert "pg_depend" in restore
    assert "deptype in ('i', 'a')" in restore.lower()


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
    """PostgreSQL refuses DROP ROLE while the role owns objects (relations, types,
    functions) — ordering is load-bearing. Mirrors the real downgrade sequence
    emitted by migration 0025."""
    statements = (
        [db_roles.ownership_restore_sql()]
        + [db_roles.type_ownership_restore_sql()]
        + [db_roles.function_ownership_restore_sql()]
        + db_roles.partition_function_restore_statements()
        + db_roles.revoke_statements()
        + [db_roles.drop_role_sql(r) for r in db_roles.ALL_ROLES]
    )
    restore_idxs = [
        i
        for i, s in enumerate(statements)
        if "owner to current_user" in s.lower()
    ]
    drop_idxs = [i for i, s in enumerate(statements) if "drop role" in s.lower()]
    assert restore_idxs, "no ownership-restore found in downgrade statements"
    assert drop_idxs, "no DROP ROLE found in downgrade statements"
    assert all(i > max(restore_idxs) for i in drop_idxs)


def test_type_and_function_transfers_exclude_extension_members() -> None:
    for sql in (
        db_roles.type_ownership_transfer_sql(),
        db_roles.function_ownership_transfer_sql(),
    ):
        assert f"owner to {db_roles.ROLE_MIGRATE}" in sql.lower()
        # Extension members (pg_trgm internals) belong to the extension — never ours
        # to re-own (pg_depend deptype 'e').
        assert "deptype = 'e'" in sql
    types_sql = db_roles.type_ownership_transfer_sql()
    assert "pg_type" in types_sql and "ALTER TYPE" in types_sql
    funcs_sql = db_roles.function_ownership_transfer_sql()
    assert "pg_proc" in funcs_sql and "pg_get_function_identity_arguments" in funcs_sql
    # Restore counterparts hand everything back to CURRENT_USER.
    assert "owner to current_user" in db_roles.type_ownership_restore_sql().lower()
    assert "owner to current_user" in db_roles.function_ownership_restore_sql().lower()


def test_partition_function_repair_is_definer_with_narrowed_execute() -> None:
    joined = _joined(db_roles.partition_function_statements())
    assert f"owner to {db_roles.ROLE_MIGRATE}" in joined
    assert "security definer" in joined
    assert "set search_path" in joined
    assert "revoke execute on function" in joined and "from public" in joined
    # Only the worker (legitimate caller) and the migrate role keep EXECUTE.
    assert f"to {db_roles.ROLE_WORKER}, {db_roles.ROLE_MIGRATE};" in joined
    assert db_roles.ROLE_API not in joined
    assert "truncate" not in joined


def test_partition_function_restore_returns_to_invoker_and_public() -> None:
    sql = _joined(db_roles.partition_function_restore_statements())
    assert "owner to current_user" in sql
    assert "security invoker" in sql
    assert "reset search_path" in sql
    assert "to public" in sql


# --- password resolution (env-first, repo-root .env fallback) ---------------------------
# HONEST NOTE: added AFTER the [feat] commit — these pass immediately (not red-first);
# they pin the resolution contract the migration/bootstrap rely on (P1-01 fail-fast
# semantics + SQL-literal safety at the boundary).


def test_dotenv_value_prefers_environment_then_repo_root_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(db_roles, "_REPO_ROOT", tmp_path)
    (tmp_path / ".env").write_text("P903_VAR=from-dotenv\nOTHER=x\n")
    monkeypatch.delenv("P903_VAR", raising=False)
    assert db_roles.dotenv_value("P903_VAR") == "from-dotenv"
    monkeypatch.setenv("P903_VAR", "from-env")
    assert db_roles.dotenv_value("P903_VAR") == "from-env"  # env wins
    assert db_roles.dotenv_value("P903_ABSENT") is None


def test_resolve_role_passwords_requires_only_missing_roles(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(db_roles, "_REPO_ROOT", tmp_path)
    (tmp_path / ".env").write_text(
        "CTI_API_DB_PASSWORD=api-pw\n"
        "CTI_WORKER_DB_PASSWORD=worker-pw\n"
        "CTI_MIGRATE_DB_PASSWORD=migrate-pw\n"
    )
    for var in db_roles.PASSWORD_ENV_VAR.values():
        monkeypatch.delenv(var, raising=False)
    # Only the MISSING roles need passwords — an existing role never re-sets one.
    got = db_roles.resolve_role_passwords({db_roles.ROLE_API})
    assert got == {db_roles.ROLE_API: "api-pw"}


def test_resolve_role_passwords_names_absent_variables(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(db_roles, "_REPO_ROOT", tmp_path)
    (tmp_path / ".env").write_text("UNRELATED=1\n")  # no CTI_* vars at all
    for var in db_roles.PASSWORD_ENV_VAR.values():
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(RuntimeError) as exc_info:
        db_roles.resolve_role_passwords({db_roles.ROLE_MIGRATE})
    # P1-01 fail-fast-by-name contract: the absent variable is named.
    assert db_roles.PASSWORD_ENV_VAR[db_roles.ROLE_MIGRATE] in str(exc_info.value)


def test_resolve_role_passwords_rejects_sql_hostile_values(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(db_roles, "_REPO_ROOT", tmp_path)
    (tmp_path / ".env").write_text("CTI_API_DB_PASSWORD=bad'quote\n")
    monkeypatch.delenv("CTI_API_DB_PASSWORD", raising=False)
    with pytest.raises(ValueError, match=db_roles.PASSWORD_ENV_VAR[db_roles.ROLE_API]):
        db_roles.resolve_role_passwords({db_roles.ROLE_API})


def test_downgrade_revokes_every_surface_that_upgrade_grants() -> None:
    joined = _joined(db_roles.revoke_statements())
    for role in db_roles.ALL_ROLES:
        assert role in joined
    assert "all tables in schema public" in joined
    assert "all sequences in schema public" in joined
    assert "create on schema public" in joined
    assert "default privileges" in joined.lower()
