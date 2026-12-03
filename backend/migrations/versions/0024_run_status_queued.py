"""P8-07 (KI-016): add 'queued' to run_status — manual triggers enqueue before execution.

PG12+ allows ALTER TYPE ADD VALUE inside a transaction, but the new literal cannot be USED in
this same transaction — hence the dedup index lands separately in 0025. Downgrade deliberately
cannot remove an enum value (PG has no DROP VALUE); old code simply never writes 'queued'.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0024_run_status_queued"
down_revision: str | None = "0023_users_updated_at"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # autocommit_block: ALTER TYPE ADD VALUE cannot be USED by later statements of the same
    # transaction (PG16), and alembic's default wraps `upgrade head` in ONE transaction — so
    # this commits standalone; 0025's index predicate can then reference 'queued'.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE run_status ADD VALUE IF NOT EXISTS 'queued'")


def downgrade() -> None:
    # Enum values cannot be dropped in place; rows already marked 'queued' would need manual
    # migration. No-op keeps downgrades safe for dev stacks (documented limitation).
    pass
