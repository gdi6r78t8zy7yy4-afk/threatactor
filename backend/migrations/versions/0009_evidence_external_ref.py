"""evidence.external_ref (P3-05): connector idempotency key for ingested intelligence.

Format '<system>:<upstream-id>' e.g. 'misp:<event-uuid>'. NULL allowed (human-entered
evidence has none); Postgres UNIQUE treats NULLs as distinct so only connector rows dedupe.
Re-ingesting an updated upstream event updates in place instead of duplicating evidence.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_evidence_external_ref"
down_revision: str | None = "0008_cve_enrichment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("evidence", sa.Column("external_ref", sa.Text, nullable=True))
    op.create_unique_constraint("uq_evidence_external_ref", "evidence", ["external_ref"])


def downgrade() -> None:
    op.drop_constraint("uq_evidence_external_ref", "evidence", type_="unique")
    op.drop_column("evidence", "external_ref")
