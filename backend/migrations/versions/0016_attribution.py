"""Attribution statements + ACH matrix (P4-06).

The ONLY surface where attribution is expressed. hypotheses and ach_matrix are jsonb because
their internal shape evolves with analytic practice; the service validates structure on write
(ratings must speak to declared hypotheses, evidence refs must exist) so what lands here is
always explainable. Level changes carry mandatory rationale — captured in audit_log.details.

Edges deliberately have no promotion path into this table: accepting even an
'attributed-to-claim' edge records that a third party asserted something, never that we did.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_attribution"
down_revision: str | None = "0015_diamond_killchain"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE statement_attribution_level AS ENUM "
        "('candidate', 'reasonable', 'confident', 'high-confidence')"
    )

    op.create_table(
        "attribution_statement",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column(
            "subject_actor_id",
            sa.Uuid(),
            sa.ForeignKey("threat_actor.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "level",
            sa.Enum(name="statement_attribution_level", create_type=False),
            nullable=False,
            server_default="candidate",
        ),
        sa.Column("hypotheses", postgresql.JSONB(), nullable=False),
        sa.Column("ach_matrix", postgresql.JSONB(), nullable=True),
        sa.Column("alternatives_considered", sa.Text(), nullable=True),
        sa.Column(
            "analyst_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_attribution_statement_actor", "attribution_statement", ["subject_actor_id"]
    )

    op.create_table(
        "attribution_statement_evidence",
        sa.Column(
            "statement_id",
            sa.Uuid(),
            sa.ForeignKey("attribution_statement.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "evidence_id",
            sa.Uuid(),
            sa.ForeignKey("evidence.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )


def downgrade() -> None:
    op.drop_table("attribution_statement_evidence")
    op.drop_index("ix_attribution_statement_actor", table_name="attribution_statement")
    op.drop_table("attribution_statement")
    op.execute("DROP TYPE statement_attribution_level")
