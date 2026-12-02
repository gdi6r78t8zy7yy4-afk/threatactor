"""Entity resolution (P3-06): candidate pairs + reversible merge decisions.

entity_candidate: deterministic detection output (external-id / name-vs-alias / shared-alias).
Unique per unordered actor pair — scans are idempotent and never mutate actors.

entity_merge: an approved decision with a full move-snapshot so it can be reverted exactly.
The loser is archived (is_active=false), never deleted; moved rows keep their ids so revert
just flips actor_id back. One merge per candidate (approved candidates cannot re-merge).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010_entity_candidates"
down_revision: str | None = "0009_evidence_external_ref"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE TYPE candidate_status AS ENUM ('open', 'approved', 'denied')")

    op.create_table(
        "entity_candidate",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("actor_a", sa.UUID(), sa.ForeignKey("threat_actor.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_b", sa.UUID(), sa.ForeignKey("threat_actor.id", ondelete="CASCADE"), nullable=False),
        # Explainability (analytical rule 6): every candidate carries the rules + details that
        # produced it, so analysts can inspect WHY a link exists before approving.
        sa.Column(
            "evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column(
            "status",
            postgresql.ENUM("open", "approved", "denied", name="candidate_status", create_type=False),
            nullable=False,
            server_default=sa.text("'open'"),
        ),
        sa.Column("decided_by", sa.UUID(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
    )
    # Unordered pair uniqueness: canonical (min,max) uuid ordering — a scan never duplicates
    # a known open pair. Partial (open only): decided pairs are final and scans skip them via
    # NOT EXISTS, so history rows don't block re-detection semantics on future schema changes.
    op.execute(
        "CREATE UNIQUE INDEX u_entity_candidate_pair ON entity_candidate"
        " (LEAST(actor_a, actor_b), GREATEST(actor_a, actor_b)) WHERE status = 'open'"
    )
    op.create_index("ix_entity_candidate_status", "entity_candidate", ["status"])

    op.create_table(
        "entity_merge",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "candidate_id", sa.UUID(), sa.ForeignKey("entity_candidate.id", ondelete="RESTRICT"),
            nullable=False, unique=True,
        ),
        sa.Column("winner_id", sa.UUID(), sa.ForeignKey("threat_actor.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("loser_id", sa.UUID(), sa.ForeignKey("threat_actor.id", ondelete="RESTRICT"), nullable=False),
        # Snapshot of moved/skipped alias + external-id row ids (with their original owner) —
        # revert flips actor_id back by id; nothing is deleted at merge time.
        sa.Column(
            "merge_data", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("merged_by", sa.UUID(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.Column("reverted_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("entity_merge")
    op.drop_index("ix_entity_candidate_status", table_name="entity_candidate")
    op.execute("DROP INDEX IF EXISTS u_entity_candidate_pair")
    op.drop_table("entity_candidate")
    op.execute("DROP TYPE candidate_status")
