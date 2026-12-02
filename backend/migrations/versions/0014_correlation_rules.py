"""Correlation rules support (P4-04): rule evidence on edges + idempotency index.

`rule_evidence` JSONB records {rule_id, inputs} per minted edge so the review queue can show
*why* a link exists (rule 6) — provenance travels with the row, not with scan logs.

The partial unique index over rule-minted rows makes idempotency a DB invariant: even two
concurrent scans cannot duplicate an open pair. Decided pairs are additionally protected by
suppression_signature (P4-03) and by the surviving decided row itself.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014_correlation_rules"
down_revision: str | None = "0013_relationships"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "relationship",
        sa.Column("rule_evidence", postgresql.JSONB(), nullable=True),
    )
    op.create_index(
        "uq_relationship_rule_pair",
        "relationship",
        ["edge_type_id", "src_type", "src_id", "dst_type", "dst_id"],
        unique=True,
        postgresql_where=sa.text("created_by LIKE 'rule:%'"),
    )


def downgrade() -> None:
    op.drop_index("uq_relationship_rule_pair", table_name="relationship")
    op.drop_column("relationship", "rule_evidence")
