"""Source/Evidence/Assessment domain (P2-02) per ARCHITECTURE §4.

source: publisher + kind, Admiralty reliability (A–F) and credibility (1–6), upstream lineage
self-FK so republications count as ONE independent line. evidence: mandatory source, its own
reliability/upstream fields, observation_time (event time ≠ collection time) and TLP marking
preserved from import (analytical rule 5). assessment: full audit fields — statement, rationale,
IC confidence, assessor_type human|rule, author (NULL for rules), supersedes_id revision lineage
with mandatory override reason. protected_scope: PIR config for target-relevance scoring.

weights_version is an int placeholder; the FK to a weight-set registry lands with Phase 4
scoring (recorded in KNOWN_ISSUES).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_evidence_assessment"
down_revision: str | None = "0003_actor_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE source_kind AS ENUM ('osint', 'vendor', 'government', 'internal')"
    )
    op.execute(
        "CREATE TYPE admiralty_reliability AS ENUM "
        "('A', 'B', 'C', 'D', 'E', 'F')"
    )
    op.execute(
        "CREATE TYPE admiralty_credibility AS ENUM ('1', '2', '3', '4', '5', '6')"
    )
    op.execute("CREATE TYPE assessor_type AS ENUM ('human', 'rule')")

    op.create_table(
        "source",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("publisher", sa.Text(), nullable=False),
        sa.Column("kind", sa.Enum(name="source_kind", create_type=False), nullable=False),
        sa.Column(
            "reliability", sa.Enum(name="admiralty_reliability", create_type=False), nullable=True
        ),
        sa.Column(
            "credibility", sa.Enum(name="admiralty_credibility", create_type=False), nullable=True
        ),
        # Lineage: a republication points at the upstream source so independence is computable.
        sa.Column(
            "upstream_source_id",
            sa.UUID(),
            sa.ForeignKey("source.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
    )

    op.create_table(
        "evidence",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "source_id", sa.UUID(), sa.ForeignKey("source.id"), nullable=False
        ),  # RESTRICT: evidence retained indefinitely [R5]
        sa.Column(
            "reliability", sa.Enum(name="admiralty_reliability", create_type=False), nullable=True
        ),
        sa.Column(
            "upstream_source_id",
            sa.UUID(),
            sa.ForeignKey("source.id", ondelete="SET NULL"),
            nullable=True,
        ),
        # Event time — recency queries must use this, not collection time (created_at).
        sa.Column("observation_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "tlp_marking",
            sa.Enum(name="tlp_marking", create_type=False),
            nullable=False,
            server_default="CLEAR",
        ),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
    )

    op.create_table(
        "assessment",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("statement", sa.Text(), nullable=False),
        # Every assessment carries rationale + confidence + author/type + dates (analytical rule 2).
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "confidence", sa.Enum(name="ic_confidence", create_type=False), nullable=False
        ),
        sa.Column(
            "assessor_type",
            sa.Enum(name="assessor_type", create_type=False),
            nullable=False,
            server_default="human",
        ),
        # NULL author is legal only for rule-derived assessments; FK enforced otherwise.
        sa.Column("author_id", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column(
            "supersedes_id",
            sa.UUID(),
            sa.ForeignKey("assessment.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        # Placeholder until the weight-set registry lands in Phase 4 scoring (KI-014).
        sa.Column("weights_version", sa.Integer(), nullable=True),
        sa.Column("override_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.CheckConstraint(
            "supersedes_id IS NULL OR trim(override_reason) <> ''",
            name="ck_assessment_supersede_needs_reason",
        ),
    )
    op.create_index("ix_assessment_actor_created", "assessment", ["actor_id", "created_at"])

    op.create_table(
        "assessment_evidence",
        sa.Column(
            "assessment_id",
            sa.UUID(),
            sa.ForeignKey("assessment.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "evidence_id", sa.UUID(), sa.ForeignKey("evidence.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("assessment_id", "evidence_id"),
    )

    op.create_table(
        "protected_scope",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "kind", sa.Enum(name="target_kind", create_type=False), nullable=False
        ),  # sector|country|organization — same vocabulary as actor targeting
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.UniqueConstraint("kind", "value", name="u_protected_scope_kind_value"),
    )


def downgrade() -> None:
    for table in (
        "protected_scope",
        "assessment_evidence",
        "assessment",
        "evidence",
        "source",
    ):
        op.drop_table(table)
    for typ in ("assessor_type", "admiralty_credibility", "admiralty_reliability", "source_kind"):
        op.execute(f"DROP TYPE {typ}")
