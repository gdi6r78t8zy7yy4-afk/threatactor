"""P9-05b: seed the backup-status widget definition into the server catalogue.

The admin backup-status widget (drill + off-host copy freshness — the UI surfacing of
ADR-028 decision 4's manual-check posture) needs a `widget_definition` row so the standard
grid-widget path + dropdown entry work. Until this seed lands, the frontend renders a pinned
admin-only card as a stopgap (it steps aside automatically once the catalogue serves the key —
pinned by the frontend's "when the server catalogue serves backup-status" test).

Idempotent: `key` is the primary key, ON CONFLICT DO NOTHING (a stack that somehow already
carries the row is a no-op; fresh DBs get it from this migration). The catalogue has no role
column — admin-only visibility is enforced client-side (ADMIN_ONLY_WIDGET_KEYS) and by the
endpoint's own admin-only 403; KI-028 records the residual.

Revision ID: 0026_backup_status_widget
Revises: 0025_least_privilege_db_roles
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_backup_status_widget"
down_revision: str | None = "0025_least_privilege_db_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        INSERT INTO widget_definition (key, title, description) VALUES
          ('backup-status', 'Backup Status', 'Drill + off-host copy freshness')
        ON CONFLICT (key) DO NOTHING
        """
    )


def downgrade() -> None:
    op.execute("DELETE FROM widget_definition WHERE key = 'backup-status'")