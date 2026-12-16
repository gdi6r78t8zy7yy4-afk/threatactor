"""Least-privilege Postgres roles — single source of truth for the role DDL/grant SQL.

P9-03 / ADR-028 decision 6 (closes the KI-003 wontfix note):

- ``cti_api``    — the API container's role: DML only (SELECT/INSERT/UPDATE/DELETE on
  tables, USAGE/SELECT on sequences). No DDL, no TRUNCATE, no schema CREATE.
- ``cti_worker`` — the worker container's role: the SAME DML surface as cti_api — no
  schema CREATE, no DROP/TRUNCATE/ALTER. Its daily partition-maintenance cron calls
  ``ensure_future_partitions``, which migration 0025 repairs to SECURITY DEFINER
  owned by cti_migrate (CREATE TABLE ... PARTITION OF requires the PARENT's owner)
  with EXECUTE granted to this role — the DEFINER runs as cti_migrate, which holds
  schema CREATE itself, so the worker needs none (QA review 15 F-03-02 removed the
  earlier legacy grant; it was headroom, not necessity).
- ``cti_migrate``— owns alembic DDL: relation ownership of every public table/sequence/
  index is transferred to it, so migrations running under it can ALTER/DROP/CREATE.
  It is NOT a superuser and has NO CREATEDB — backup drills create/drop scratch
  databases and therefore run under the OWNER role in a maintenance context
  (documented trade-off, ADR-028 decision 6).

Consumers: migration 0025 (bootstrap-on-migrate path) and
``scripts/bootstrap_db_roles.py`` (owner-side path used by ``make migrate`` before the
alembic step connects as cti_migrate). Both are idempotent — re-running is safe and
never duplicates or re-sets an existing role (password rotation is a manual
``ALTER ROLE ... PASSWORD``; see .env.example).

SQL-safety note: role passwords are interpolated into SQL literals, so they are
validated against a URL-safe charset (no quotes/whitespace/semicolons) before use —
the same guidance .env already gives for values embedded in DSNs.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path

ROLE_API = "cti_api"
ROLE_WORKER = "cti_worker"
ROLE_MIGRATE = "cti_migrate"
ALL_ROLES: tuple[str, ...] = (ROLE_API, ROLE_WORKER, ROLE_MIGRATE)

#: Environment variable carrying each role's password (env-first, repo-root .env fallback).
PASSWORD_ENV_VAR: dict[str, str] = {
    ROLE_API: "CTI_API_DB_PASSWORD",
    ROLE_WORKER: "CTI_WORKER_DB_PASSWORD",
    ROLE_MIGRATE: "CTI_MIGRATE_DB_PASSWORD",
}

# URL-safe charset only (matches the .env DSN-embedding guidance). Anything else — quotes,
# whitespace, semicolons, backslashes — is rejected: passwords become SQL literals.
_PASSWORD_RE = re.compile(r"^[A-Za-z0-9._+/=-]+$")

# Relation kinds the ownership transfer walks (tables, partitioned tables, sequences,
# indexes, materialized views, views, foreign tables). Indexes ride along so a future
# migration's CREATE INDEX / DROP INDEX under cti_migrate never trips on ownership.
_TRANSFER_KINDS = ("r", "p", "S", "i", "m", "v", "f")

# User-defined type kinds the type transfer walks: enums, domains, ranges, multiranges.
# Table-backed composites/base types are NOT listed — they follow their table's owner
# automatically (observed: all 'c'/'b' table types moved with the relation transfer).
_TRANSFER_TYPE_KINDS = ("e", "d", "r", "m")

_ALTER_KEYWORD_CASE = """CASE r.relkind
        WHEN 'S' THEN 'SEQUENCE'
        WHEN 'i' THEN 'INDEX'
        WHEN 'm' THEN 'MATERIALIZED VIEW'
        WHEN 'v' THEN 'VIEW'
        WHEN 'f' THEN 'FOREIGN TABLE'
        ELSE 'TABLE'
      END"""


def validate_role_password(role: str, password: str) -> None:
    """Reject empty or SQL-hostile passwords, naming the offending variable.

    Raises ValueError whose message contains ``PASSWORD_ENV_VAR[role]`` — the same
    fail-fast-by-name contract the app's settings loader uses for missing variables.
    """
    var = PASSWORD_ENV_VAR[role]
    if not _PASSWORD_RE.match(password):
        raise ValueError(
            f"{var} must be a non-empty URL-safe value (letters, digits and . _ + / = - "
            f"only) — it is interpolated into SQL literals and DSNs. Rotate/replace the "
            f"value (generate with: openssl rand -hex 32)."
        )


_REPO_ROOT = Path(__file__).resolve().parents[3]


def dotenv_value(name: str) -> str | None:
    """Environment first, then repo-root .env (mirrors tests/db_utils.env_file_value —
    CI/containers set variables directly; local runs fall back to the gitignored .env;
    inside a production container there is no .env and the environment is the only
    source, per ADR-028 decision 7)."""
    from_env = os.environ.get(name)
    if from_env is not None:
        return from_env
    env_file = _REPO_ROOT / ".env"
    if not env_file.exists():
        return None
    for line in env_file.read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    return None


def resolve_role_passwords(missing: Iterable[str]) -> dict[str, str]:
    """Passwords for the roles that must be created — a password is required ONLY for a
    missing role (existing roles are never re-set; rotation is a manual ALTER ROLE).
    Raises RuntimeError naming every absent variable (P1-01 fail-fast-by-name contract)."""
    passwords: dict[str, str] = {}
    absent: list[str] = []
    for role in sorted(set(missing)):
        var = PASSWORD_ENV_VAR[role]
        value = dotenv_value(var)
        if not value:
            absent.append(var)
            continue
        validate_role_password(role, value)
        passwords[role] = value
    if absent:
        raise RuntimeError(
            "P9-03 role bootstrap: role(s) "
            + ", ".join(sorted(set(missing)))
            + " do not exist yet and their password variable(s) are missing: "
            + ", ".join(absent)
            + ". Set them in the environment (or the repo-root .env for local runs)"
            " — see .env.example."
        )
    return passwords


def create_role_sql(role: str, password: str) -> str:
    """Idempotent CREATE ROLE — guarded both ways (pre-check AND duplicate_object handler,
    so concurrent first-runs across databases cannot race into an error)."""
    validate_role_password(role, password)
    return (
        "DO $do$ BEGIN\n"  # nosec B608 — DDL generation: constants + charset-validated password
        f"  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"    CREATE ROLE {role} LOGIN PASSWORD '{password}'\n"
        "      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;\n"
        "  END IF;\n"
        "EXCEPTION\n"
        "  WHEN duplicate_object THEN NULL;\n"
        "END $do$;"
    )


def drop_role_sql(role: str) -> str:
    """Guarded DROP ROLE (downgrade). Only undefined_object is swallowed — a role that
    still owns objects or is still granted somewhere fails LOUDLY (PostgreSQL dependency
    error), which is the correct outcome: fix the references, re-run."""
    return (
        "DO $do$ BEGIN\n"  # nosec B608 — DDL generation: constants + charset-validated password
        f"  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"    DROP ROLE {role};\n"
        "  END IF;\n"
        "EXCEPTION\n"
        "  WHEN undefined_object THEN NULL;\n"
        "END $do$;"
    )


def grant_statements() -> list[str]:
    """Per-database DML surface. Re-runnable by the relation owner (or a superuser) —
    which is why migration 0025 can re-apply these as cti_migrate AFTER the bootstrap
    transferred ownership. Schema-level grants are separate (see schema_grant_statements)."""
    stmts: list[str] = []
    for role in ALL_ROLES:
        stmts.append(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role};"
        )
        stmts.append(
            f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role};"
        )
    return stmts


def schema_grant_statements() -> list[str]:
    """CREATE on schema public — the migrate role ONLY. Executed by the OWNER/superuser
    path (bootstrap, or 0025 when it runs as a superuser): schema ownership belongs to
    the database owner, so cti_migrate cannot re-apply these itself. cti_api is
    deliberately absent — no DDL surface at all.

    QA review 15 F-03-02 (tightened): the worker's CREATE grant was REMOVED — QA proved
    empirically it is not needed by the partition cron (ensure_future_partitions is
    SECURITY DEFINER owned by cti_migrate, which holds CREATE itself; the worker's
    EXECUTE grant on the function is its sanctioned maintenance path). The explicit
    REVOKE heals databases bootstrapped before the fix (REVOKE of an unheld privilege
    is a PostgreSQL no-op — idempotent)."""
    return [
        # Heal pre-F-03-02 state (the worker's legacy 'operational DDL surface' grant,
        # proven unnecessary by QA review 15) before/alongside the grant below.
        f"REVOKE CREATE ON SCHEMA public FROM {ROLE_WORKER};",
        f"GRANT CREATE ON SCHEMA public TO {ROLE_MIGRATE};",
    ]


def default_privileges_sql(target_role: str) -> list[str]:
    """Future-proofing: objects CREATED BY ``target_role`` in schema public automatically
    carry the service DML surface. Without this, the next migration run as cti_migrate
    would create tables cti_api cannot read — a silent app-breaking landmine."""
    grantees = ", ".join((ROLE_API, ROLE_WORKER))
    return [
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {target_role} IN SCHEMA public "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {grantees};",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {target_role} IN SCHEMA public "
        f"GRANT USAGE, SELECT ON SEQUENCES TO {grantees};",
    ]


def _linked_sequence_exclusion() -> str:
    """Sequences linked to a table cannot have their owner changed directly — they
    FOLLOW their table's owner automatically (verified empirically: after
    ``ALTER TABLE ... OWNER TO cti_migrate`` a serial sequence's owner followed).
    Transferring the table is enough; attempting the sequence aborts the whole DO
    block. BOTH pg_depend deptypes matter (QA review 15 F-03-01): identity columns
    and OWNED BY record deptype 'i' (internal — the dev-stack audit_log_id_seq
    discovery) and SERIAL columns record deptype 'a' (auto). Filtering only 'i' let
    serial sequences through: ``FeatureNotSupportedError: cannot change owner of
    sequence ... linked to table`` mid-bootstrap, exit 1, partial state,
    deterministic on re-run. SHARED by the transfer and restore paths — one source
    of truth."""
    return (
        "      AND (c.relkind <> 'S' OR NOT EXISTS ("
        "SELECT 1 FROM pg_depend d "
        "WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid "
        "AND d.deptype IN ('i', 'a')))\n"
    )


def ownership_transfer_sql() -> str:
    """Move ownership of every public relation to cti_migrate (idempotent — relations it
    already owns are skipped). PostgreSQL restricts ALTER/DROP TABLE to the owner, so
    this is what makes 'cti_migrate owns alembic DDL' operationally true for tables
    created by earlier roles. Requires cti_migrate to exist (callers create roles first)."""
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT c.relname, c.relkind\n"
        "    FROM pg_class c\n"
        "    JOIN pg_namespace n ON n.oid = c.relnamespace\n"
        "    WHERE n.nspname = 'public'\n"
        f"      AND c.relkind IN { _pg_in_list(_TRANSFER_KINDS) }\n"
        + _linked_sequence_exclusion()
        + f"      AND c.relowner <> '{ROLE_MIGRATE}'::regrole\n"
        "  LOOP\n"
        "    EXECUTE format('ALTER %s %I OWNER TO "
        + ROLE_MIGRATE
        + f"', {_ALTER_KEYWORD_CASE}, r.relname);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def ownership_restore_sql() -> str:
    """Downgrade counterpart: hand every relation owned by any of the three roles back
    to CURRENT_USER before the roles are dropped (DROP ROLE refuses owned objects).
    Linked sequences follow their table back automatically (same exclusion as transfer)."""
    role_list = _pg_in_list(ALL_ROLES)
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT c.relname, c.relkind\n"
        "    FROM pg_class c\n"
        "    JOIN pg_namespace n ON n.oid = c.relnamespace\n"
        "    WHERE n.nspname = 'public'\n"
        f"      AND c.relkind IN { _pg_in_list(_TRANSFER_KINDS) }\n"
        + _linked_sequence_exclusion()
        + "      AND c.relowner IN (SELECT oid FROM pg_roles WHERE rolname IN "  # nosec B608 — DDL generation: constants only
        f"{role_list})\n"
        "  LOOP\n"
        "    EXECUTE format('ALTER %s %I OWNER TO CURRENT_USER', "
        f"{_ALTER_KEYWORD_CASE}, r.relname);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def partition_function_statements() -> list[str]:
    """Repair the worker's partition-maintenance path for the role model.

    ensure_future_partitions (0022) is SECURITY INVOKER and executes
    ``CREATE TABLE ... PARTITION OF audit_log/collection_run`` — which PostgreSQL only
    allows for the PARENT TABLE's OWNER. Under least privilege nobody in the request
    path owns those tables (cti_migrate does, by design), so the worker's daily cron
    would fail the moment a partition is actually missing. Fix: SECURITY DEFINER owned
    by cti_migrate (the tables' owner), search_path pinned, and EXECUTE revoked from
    PUBLIC — only cti_worker (the legitimate caller) and cti_migrate keep it, so the
    api role still gets a plain 42501 if it ever tries. The function body is fixed SQL
    (no user input beyond an integer), so the definer surface stays minimal.
    """
    fn = "ensure_future_partitions(integer)"
    return [
        f"ALTER FUNCTION {fn} OWNER TO {ROLE_MIGRATE};",
        f"ALTER FUNCTION {fn} SECURITY DEFINER;",
        f"ALTER FUNCTION {fn} SET search_path = public, pg_temp;",
        f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC;",
        f"GRANT EXECUTE ON FUNCTION {fn} TO {ROLE_WORKER}, {ROLE_MIGRATE};",
    ]


def partition_function_restore_statements() -> list[str]:
    """Downgrade counterpart: restore 0022's original state (SECURITY INVOKER, owned by
    the running role, EXECUTE for PUBLIC) so DROP ROLE never trips on the function."""
    fn = "ensure_future_partitions(integer)"
    return [
        f"ALTER FUNCTION {fn} OWNER TO CURRENT_USER;",
        f"ALTER FUNCTION {fn} SECURITY INVOKER;",
        f"ALTER FUNCTION {fn} RESET search_path;",
        f"REVOKE EXECUTE ON FUNCTION {fn} FROM {ROLE_WORKER}, {ROLE_MIGRATE};",
        f"GRANT EXECUTE ON FUNCTION {fn} TO PUBLIC;",
    ]


def type_ownership_transfer_sql() -> str:
    """Move user-defined types (enums/domains/ranges/multiranges) to cti_migrate.

    PostgreSQL restricts ALTER TYPE to the type's owner — and this repo's migration
    history includes ALTER TYPE ... ADD VALUE (0024). Without this, the next enum
    change run as cti_migrate would fail on owner-created enums. Extension members
    (pg_depend deptype 'e', e.g. pg_trgm's gtrgm type) are excluded — they belong to
    the extension, not to us."""
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT t.typname\n"
        "    FROM pg_type t\n"
        "    JOIN pg_namespace n ON n.oid = t.typnamespace\n"
        "    WHERE n.nspname = 'public'\n"
        f"      AND t.typtype IN { _pg_in_list(_TRANSFER_TYPE_KINDS) }\n"
        f"      AND t.typowner <> '{ROLE_MIGRATE}'::regrole\n"
        "      AND NOT EXISTS (SELECT 1 FROM pg_depend d "
        "WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')\n"
        "  LOOP\n"
        f"    EXECUTE format('ALTER TYPE %I OWNER TO {ROLE_MIGRATE}', r.typname);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def type_ownership_restore_sql() -> str:
    """Downgrade counterpart: user-defined types owned by any of the three roles go
    back to CURRENT_USER before DROP ROLE (owned types are a dependency)."""
    role_list = _pg_in_list(ALL_ROLES)
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT t.typname\n"
        "    FROM pg_type t\n"
        "    JOIN pg_namespace n ON n.oid = t.typnamespace\n"
        "    WHERE n.nspname = 'public'\n"
        f"      AND t.typtype IN { _pg_in_list(_TRANSFER_TYPE_KINDS) }\n"
        "      AND t.typowner IN (SELECT oid FROM pg_roles WHERE rolname IN "
        f"{role_list})\n"
        "  LOOP\n"
        "    EXECUTE format('ALTER TYPE %I OWNER TO CURRENT_USER', r.typname);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def function_ownership_transfer_sql() -> str:
    """Move non-extension functions in schema public to cti_migrate (app functions
    like the users.updated_at trigger function — a future migration replacing one
    needs ownership). Extension members (pg_trgm internals) are excluded;
    ensure_future_partitions is handled with extra steps by
    partition_function_statements (SECURITY DEFINER + EXECUTE narrowing)."""
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args\n"
        "    FROM pg_proc p\n"
        "    JOIN pg_namespace n ON n.oid = p.pronamespace\n"
        "    WHERE n.nspname = 'public'\n"
        f"      AND p.proowner <> '{ROLE_MIGRATE}'::regrole\n"
        "      AND NOT EXISTS (SELECT 1 FROM pg_depend d "
        "WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')\n"
        "  LOOP\n"
        f"    EXECUTE format('ALTER FUNCTION %I(%s) OWNER TO {ROLE_MIGRATE}', r.proname, r.args);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def function_ownership_restore_sql() -> str:
    """Downgrade counterpart: functions owned by any of the three roles go back to
    CURRENT_USER before DROP ROLE."""
    role_list = _pg_in_list(ALL_ROLES)
    return (
        "DO $do$\n"  # nosec B608 — DDL generation: catalog-driven, constants only
        "DECLARE\n"
        "  r record;\n"
        "BEGIN\n"
        "  FOR r IN\n"
        "    SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args\n"
        "    FROM pg_proc p\n"
        "    JOIN pg_namespace n ON n.oid = p.pronamespace\n"
        "    WHERE n.nspname = 'public'\n"
        "      AND p.proowner IN (SELECT oid FROM pg_roles WHERE rolname IN "
        f"{role_list})\n"
        "  LOOP\n"
        "    EXECUTE format('ALTER FUNCTION %I(%s) OWNER TO CURRENT_USER', r.proname, r.args);\n"
        "  END LOOP;\n"
        "END $do$;"
    )


def revoke_statements(runner_role: str | None = None) -> list[str]:
    """Undo everything grant_statements/schema_grant_statements/default_privileges_sql
    set. ``runner_role`` (the role 0025 ran as, when known) gets its default-privilege
    entries revoked too. Run AFTER ownership_restore_sql so the executor (owner or
    superuser) can revoke on the relations."""
    roles = ", ".join(ALL_ROLES)
    stmts: list[str] = []
    targets = [ROLE_MIGRATE]
    if runner_role and runner_role != ROLE_MIGRATE:
        targets.append(runner_role)
    for target in targets:
        stmts.append(
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {target} IN SCHEMA public "
            f"REVOKE ALL ON TABLES FROM {ROLE_API}, {ROLE_WORKER};"
        )
        stmts.append(
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {target} IN SCHEMA public "
            f"REVOKE ALL ON SEQUENCES FROM {ROLE_API}, {ROLE_WORKER};"
        )
    stmts.append(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {roles};")
    stmts.append(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {roles};")
    stmts.append(f"REVOKE CREATE ON SCHEMA public FROM {ROLE_WORKER}, {ROLE_MIGRATE};")
    return stmts


def _pg_in_list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"
