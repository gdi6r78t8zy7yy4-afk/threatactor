"""Weight-set registry + assessment pinning (P4-07, closes KI-014).

Exactly one weight set may be active — enforced by a partial unique index rather than app
logic. Weights carry the five fixed dimension keys (DB CHECK on jsonb key presence); values
are relative priorities in [0,1] and deliberately NOT required to sum to 1 — normalisation is
a presentation concern of the scoring service, not an invariant that should reject analyst
drafts.

assessment.weights_version becomes a real FK to weight_set.version. Existing rows are backfilled
to v1 (the only set they could have been produced under) before the constraint is added, so
history keeps its meaning instead of being rewritten by it.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017_weight_sets"
down_revision: str | None = "0016_attribution"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "weight_set",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("weights", postgresql.JSONB(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "created_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("version", name="uq_weight_set_version"),
        sa.CheckConstraint(
            "weights ? 'capability' AND weights ? 'intent' AND weights ? 'opportunity'"
            " AND weights ? 'target_relevance' AND weights ? 'activity'",
            name="ck_weight_set_dimensions",
        ),
    )
    op.create_index(
        "uq_weight_set_active",
        "weight_set",
        ["is_active"],
        unique=True,
        postgresql_where=sa.text("is_active"),
    )

    # Baseline set — the relative priorities in use since P2-04 shipped scoring placeholders.
    op.execute(
        """
        INSERT INTO weight_set (version, weights, is_active) VALUES
          (1, '{"capability": 0.30, "intent": 0.25, "opportunity": 0.20,"""
              """ "target_relevance": 0.15, "activity": 0.10}'::jsonb, true)
        """
    )

    # KI-014: backfill then pin — every historical assessment was produced under v1 semantics.
    op.execute("UPDATE assessment SET weights_version = 1 WHERE weights_version IS NULL")
    op.create_foreign_key(
        "fk_assessment_weights_version",
        "assessment",
        "weight_set",
        ["weights_version"],
        ["version"],
        ondelete="RESTRICT",
    )
    op.alter_column("assessment", "weights_version", existing_type=sa.Integer(), nullable=False)


def downgrade() -> None:
    op.drop_constraint("fk_assessment_weights_version", "assessment", type_="foreignkey")
    op.alter_column("assessment", "weights_version", existing_type=sa.Integer(), nullable=True)
    op.drop_index("uq_weight_set_active", table_name="weight_set")
    op.drop_table("weight_set")
