"""P8-02 (KI-006): BEFORE UPDATE trigger keeping users.updated_at fresh.

No app code ever issued UPDATE users, so updated_at was frozen at insert time. The generic
set_row_updated_at() function bumps updated_at = now() ONLY when the statement did not set it
itself (NEW IS NOT DISTINCT FROM OLD) — explicit values stay authoritative for backfills.
Function is table-agnostic so future tables can reuse the same trigger pattern.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0023_users_updated_at"
down_revision: str | None = "0022_partition_maintenance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION set_row_updated_at() RETURNS trigger LANGUAGE plpgsql AS $fn$
        BEGIN
            IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
                NEW.updated_at := now();
            END IF;
            RETURN NEW;
        END
        $fn$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_users_updated_at BEFORE UPDATE ON users
            FOR EACH ROW EXECUTE FUNCTION set_row_updated_at()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_users_updated_at ON users")
    op.execute("DROP FUNCTION IF EXISTS set_row_updated_at()")
