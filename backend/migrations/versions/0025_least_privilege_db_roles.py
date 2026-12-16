"""P9-03 (ADR-028 decision 6, closes the KI-003 wontfix note): least-privilege DB roles.

Creates cti_api (DML only) / cti_worker (the same DML surface — its partition
maintenance runs through the SECURITY DEFINER ensure_future_partitions owned by
cti_migrate; QA review 15 F-03-02 removed its legacy schema-CREATE grant as
proven unnecessary) / cti_migrate (owns alembic DDL), grants the exact surface,
transfers public relation ownership to cti_migrate, and sets default privileges so
future migration-created tables stay readable by the service roles. The SQL itself
lives in app.core.db_roles — the single source of truth shared with
scripts/bootstrap_db_roles.py.

Roles are CLUSTER-level; grants/ownership/default-privileges are PER-DATABASE. That split
is deliberate: every fresh database (CI service containers, per-module test DBs, a new
dev volume) runs this migration as its owner/superuser and comes up with the full
least-privilege surface — no init scripts, no manual steps, idempotent on re-run.

Password handling: role passwords come from CTI_API_DB_PASSWORD / CTI_WORKER_DB_PASSWORD /
CTI_MIGRATE_DB_PASSWORD (environment first, repo-root .env fallback for local runs — the
same resolution order tests/db_utils.env_file_value uses). A password is required ONLY for
a role this run actually has to create; existing roles are never re-set (rotation is a
manual ALTER ROLE ... PASSWORD — see .env.example).

Schema-CREATE grants (migrate role only — F-03-02) need the schema owner or a
superuser: when this migration runs as superuser (CI, fresh-database tier,
owner-side `make migrate` stage 1) it grants them (and revokes the worker's
legacy grant); when it runs as cti_migrate (the dev-stack alembic stage) it
VERIFIES the bootstrap already granted them and refuses loudly otherwise.

Downgrade (run as the owner/superuser — DROP ROLE refuses role-owned objects, and this
migration hands ownership to cti_migrate): restore ownership to the running role, revoke
every surface, drop the three roles (guarded). Cross-database grants/ownership elsewhere
in the cluster make DROP ROLE fail loudly by design — fix the references, re-run.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.core import db_roles

revision: str = "0025_least_privilege_db_roles"
down_revision: str | None = "0024_run_status_queued"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    in_list = "(" + ", ".join(f"'{r}'" for r in db_roles.ALL_ROLES) + ")"
    existing = {
        str(row[0])
        for row in bind.execute(
            sa.text(f"SELECT rolname FROM pg_roles WHERE rolname IN {in_list}")  # noqa: S608 — fixed constants
        )
    }
    missing = set(db_roles.ALL_ROLES) - existing

    # 1. Roles (cluster-level) — only the missing ones need a password.
    passwords = db_roles.resolve_role_passwords(missing)
    for role in sorted(missing):
        op.execute(db_roles.create_role_sql(role, passwords[role]))

    # 2. Per-database DML surface (re-runnable by the relation owner or a superuser).
    for stmt in db_roles.grant_statements():
        op.execute(stmt)

    # 3. Schema CREATE (migrate role only — QA review 15 F-03-02 removed the worker's
    #    legacy grant: the partition cron runs through the SECURITY DEFINER function as
    #    cti_migrate, which holds CREATE itself). Needs the schema
    #    owner/superuser — verify-only when running as cti_migrate post-bootstrap.
    is_superuser = bool(
        bind.execute(
            sa.text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        ).scalar_one()
    )
    current_role = str(bind.execute(sa.text("SELECT current_user")).scalar_one())
    if is_superuser:
        for stmt in db_roles.schema_grant_statements():
            op.execute(stmt)
    else:
        # Only cti_migrate must hold CREATE — the worker deliberately does NOT (F-03-02:
        # its partition maintenance goes through the DEFINER function, not schema DDL).
        has_create = bind.execute(
            sa.text("SELECT has_schema_privilege(:role, 'public', 'CREATE')"),
            {"role": db_roles.ROLE_MIGRATE},
        ).scalar_one()
        if not has_create:
            raise RuntimeError(
                f"P9-03: {db_roles.ROLE_MIGRATE} lacks CREATE on schema public and this "
                "migration is not running as superuser/schema-owner — run the owner-side "
                "bootstrap first (backend/scripts/bootstrap_db_roles.py, normally via "
                "`make migrate`)."
            )

    # 3b. The worker's partition-maintenance function: CREATE TABLE ... PARTITION OF
    #     needs the PARENT's owner, so the function becomes SECURITY DEFINER owned by
    #     cti_migrate with EXECUTE narrowed to worker/migrate. Runnable by the
    #     superuser path AND by cti_migrate when it owns the function (fresh-volume
    #     chain: 0022 ran under it in this same transaction); otherwise the
    #     owner-side bootstrap did it — verify rather than assume.
    fn_owner = bind.execute(
        sa.text(
            "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public' AND p.proname = 'ensure_future_partitions'"
        )
    ).scalar_one_or_none()
    if is_superuser or fn_owner == current_role:
        for stmt in db_roles.partition_function_statements():
            op.execute(stmt)
    else:
        repaired = bind.execute(
            sa.text(
                "SELECT p.prosecdef "
                "AND pg_get_userbyid(p.proowner) = :migrate_role "
                "AND has_function_privilege(:worker, 'ensure_future_partitions(integer)', 'EXECUTE') "
                "FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'public' AND p.proname = 'ensure_future_partitions'"
            ),
            {"migrate_role": db_roles.ROLE_MIGRATE, "worker": db_roles.ROLE_WORKER},
        ).scalar_one_or_none()
        if not repaired:
            raise RuntimeError(
                "P9-03: ensure_future_partitions is not in its least-privilege state "
                "(SECURITY DEFINER owned by cti_migrate, EXECUTE for the worker) and "
                "this migration cannot repair it as the current role — run the owner-side "
                "bootstrap first (backend/scripts/bootstrap_db_roles.py, via `make migrate`)."
            )

    # 4. Default privileges: future objects created by cti_migrate (and by the current
    #    migration runner) keep the service DML surface — the next migration must never
    #    silently produce tables the API cannot read.
    for stmt in db_roles.default_privileges_sql(db_roles.ROLE_MIGRATE):
        op.execute(stmt)
    if current_role != db_roles.ROLE_MIGRATE:
        for stmt in db_roles.default_privileges_sql(current_role):
            op.execute(stmt)

    # 5. Ownership transfer — makes 'cti_migrate owns alembic DDL' operationally true
    #    for tables created by earlier roles (PostgreSQL restricts ALTER/DROP to owners).
    op.execute(db_roles.ownership_transfer_sql())

    # 5b/5c. User-defined types (enums — ALTER TYPE ... ADD VALUE is an established
    # migration pattern here, e.g. 0024) and non-extension app functions likewise.
    op.execute(db_roles.type_ownership_transfer_sql())
    op.execute(db_roles.function_ownership_transfer_sql())


def downgrade() -> None:
    bind = op.get_bind()
    current_role = str(bind.execute(sa.text("SELECT current_user")).scalar_one())
    # Ownership back FIRST: DROP ROLE refuses role-owned objects (relations, types,
    # functions), and REVOKE needs the executor to own (or be superuser over) them.
    op.execute(db_roles.ownership_restore_sql())
    op.execute(db_roles.type_ownership_restore_sql())
    op.execute(db_roles.function_ownership_restore_sql())
    for stmt in db_roles.partition_function_restore_statements():
        op.execute(stmt)
    for stmt in db_roles.revoke_statements(runner_role=current_role):
        op.execute(stmt)
    for role in db_roles.ALL_ROLES:
        op.execute(db_roles.drop_role_sql(role))