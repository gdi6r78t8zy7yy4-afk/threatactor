#!/usr/bin/env python3
"""P9-03: idempotent DB-role bootstrap — the OWNER side of `make migrate` (stage 1).

Creates the cti_api / cti_worker / cti_migrate roles (passwords from the
CTI_*_DB_PASSWORD variables), applies the per-database grant surface, and transfers
public relation ownership to cti_migrate — all as the OWNER role — so `make migrate`
stage 2 can then run alembic as the least-privileged cti_migrate (ADR-028 decision 6:
cti_migrate owns alembic DDL; the api container itself never holds DDL rights).

Why a script AND migration 0025? Roles are cluster-level but grants/ownership are
per-database, and CREATE ROLE needs owner/superuser rights. Migration 0025 covers every
path where alembic runs as the owner/superuser (CI, fresh-database tier). This script
covers the dev/prod-stack path where alembic deliberately runs as cti_migrate — it must
therefore bootstrap the roles + grants + ownership transfer BEFORE that connection
exists. Both sides share app.core.db_roles, so the two can never drift apart.

Idempotent: safe to re-run any time. Existing roles are NEVER re-set (password rotation
is a manual ``ALTER ROLE ... PASSWORD`` — the guard here would otherwise silently reset
credentials on every migrate). Prints no secrets.

Usage:  cd backend && .venv/bin/python scripts/bootstrap_db_roles.py
        (this is exactly what `make migrate` runs; the variables come from the
        environment or the repo-root .env — PGHOST overrides the 127.0.0.1 default)
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

# backend on sys.path (seed_demo precedent)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import asyncpg  # noqa: E402

from app.core import db_roles  # noqa: E402


def _required(name: str) -> str:
    value = db_roles.dotenv_value(name)
    if not value:
        raise SystemExit(
            f"bootstrap_db_roles: missing required variable {name} "
            "(set it in the environment or the repo-root .env — see .env.example)"
        )
    return value


async def bootstrap() -> None:
    host = os.environ.get("PGHOST", "127.0.0.1")
    port = int(_required("POSTGRES_PORT"))
    user = _required("POSTGRES_USER")
    password = _required("POSTGRES_PASSWORD")
    database = _required("POSTGRES_DB")

    conn = await asyncpg.connect(
        host=host, port=port, user=user, password=password, database=database
    )
    try:
        # 0. Extension prerequisite: migration 0003 creates pg_trgm (a TRUSTED
        #    extension). CREATE EXTENSION needs the database owner/superuser, so the
        #    owner-side bootstrap pre-creates it — the alembic-as-cti_migrate stage's
        #    `CREATE EXTENSION IF NOT EXISTS` then becomes a clean no-op (verified:
        #    non-owner IF NOT EXISTS on an existing trusted extension does not error).
        #    pg_trgm is currently the ONLY extension the migrations use; if that
        #    changes, add it here (grep the migrations for CREATE EXTENSION).
        await conn.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

        in_list = "(" + ", ".join(f"'{r}'" for r in db_roles.ALL_ROLES) + ")"
        existing = {
            row["rolname"]
            for row in await conn.fetch(
                f"SELECT rolname FROM pg_roles WHERE rolname IN {in_list}"  # noqa: S608 — fixed constants
            )
        }
        missing = set(db_roles.ALL_ROLES) - existing

        # 1. Roles — only missing ones are created (and only they need passwords).
        passwords = db_roles.resolve_role_passwords(missing)
        for role in sorted(missing):
            await conn.execute(db_roles.create_role_sql(role, passwords[role]))

        # 2. Per-database grant surface (owner can grant on the relations it owns).
        for stmt in db_roles.grant_statements():
            await conn.execute(stmt)
        # 3. Schema CREATE — owner/superuser path (this script runs as the owner).
        for stmt in db_roles.schema_grant_statements():
            await conn.execute(stmt)
        # 3b. Partition-maintenance function — only when it already exists (on a fresh
        # volume the alembic chain creates it afterwards, and migration 0025 repairs
        # it there under cti_migrate, which owns it from birth).
        fn_exists = await conn.fetchval(
            "SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public' AND p.proname = 'ensure_future_partitions'"
        )
        if fn_exists:
            for stmt in db_roles.partition_function_statements():
                await conn.execute(stmt)
        # 4. Default privileges for future objects (migrate role + the owner role).
        for stmt in db_roles.default_privileges_sql(db_roles.ROLE_MIGRATE):
            await conn.execute(stmt)
        if user != db_roles.ROLE_MIGRATE:
            for stmt in db_roles.default_privileges_sql(user):
                await conn.execute(stmt)

        # 5. Ownership transfer — count first so the summary can report what moved.
        pending = await conn.fetchval(
            "SELECT count(*) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relowner <> $1::regrole",
            db_roles.ROLE_MIGRATE,
        )
        await conn.execute(db_roles.ownership_transfer_sql())
        # 5b/5c. User-defined types (enums) and non-extension app functions likewise —
        # same rationale as migration 0025 steps 5b/5c.
        await conn.execute(db_roles.type_ownership_transfer_sql())
        await conn.execute(db_roles.function_ownership_transfer_sql())

        # Summary — role names and counts only; NEVER passwords or the owner password.
        print(f"bootstrap_db_roles: database={database} connected as owner={user}")
        for role in sorted(existing):
            print(f"  role {role}: already exists (password NOT re-set)")
        for role in sorted(missing):
            print(f"  role {role}: created")
        print(
            "  grants: DML surface applied; schema CREATE -> "
            f"{db_roles.ROLE_MIGRATE} only (worker's legacy grant revoked — QA-15 F-03-02)"
        )
        print(
            "  partition function: "
            + (
                f"ensure_future_partitions -> SECURITY DEFINER owned by {db_roles.ROLE_MIGRATE}, "
                "EXECUTE for worker/migrate only"
                if fn_exists
                else "not present yet (fresh database) — migration 0025 will handle it"
            )
        )
        print(
            "  default privileges: future objects created by "
            f"{db_roles.ROLE_MIGRATE}" + (f" or {user}" if user != db_roles.ROLE_MIGRATE else "")
            + " carry the DML surface"
        )
        print(f"  ownership: {pending} relation(s) transferred to {db_roles.ROLE_MIGRATE}")
        print(
            "  ownership: user-defined types + non-extension functions -> "
            f"{db_roles.ROLE_MIGRATE}"
        )
        print("  extensions: pg_trgm ensured (owner-side prerequisite for 0003)")
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(bootstrap())
