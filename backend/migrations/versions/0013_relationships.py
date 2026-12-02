"""Relationship core + versioned edge-type registry (P4-03).

Edges are typed through `edge_type_registry` rows: directionality, allowed entity-type pairs
(jsonb), transitivity policy and a tier ceiling. Endpoints stay polymorphic (entity_type text +
uuid) so new entity kinds can participate without schema churn — pair validation happens in the
service against the registry.

Two DB invariants encode analytical discipline (rules 1/6):
- rule-minted edges (`created_by LIKE 'rule:%'`) are capped at tier 'suspected';
- self-loops are impossible.

`suppression_signature` keyed (rule_id, src, dst) is the memory that keeps dismissed rule
edges from being re-minted by later scans (P4-04).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013_relationships"
down_revision: str | None = "0012_campaigns"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE edge_directionality AS ENUM ('directed', 'undirected')"
    )
    op.execute(
        "CREATE TYPE confidence_tier AS ENUM ('confirmed', 'assessed', 'suspected')"
    )
    op.execute(
        "CREATE TYPE review_state AS ENUM "
        "('pending', 'accepted', 'rejected', 'suppressed')"
    )

    op.create_table(
        "edge_type_registry",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column(
            "directionality",
            sa.Enum(name="edge_directionality", create_type=False),
            nullable=False,
        ),
        # entity_type → allowed counterpart types; undirected types keep it symmetric.
        sa.Column("allowed_pairs", postgresql.JSONB(), nullable=False),
        sa.Column("transitive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "tier_ceiling",
            sa.Enum(name="confidence_tier", create_type=False),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("slug", name="uq_edge_type_slug"),
    )

    # Initial vocabulary — deliberate, reviewable additions only (versioned registry).
    # tier_ceiling = max confidence an edge of this type can carry at all; rule-minted rows get
    # the additional 'suspected' cap from the relationship CHECK, claims from service validation.
    op.execute(
        """
        INSERT INTO edge_type_registry (slug, label, directionality, allowed_pairs, transitive,
                                        tier_ceiling) VALUES
          ('shares-infrastructure', 'Shares infrastructure', 'undirected',
           '{"threat_actor": ["threat_actor", "infrastructure"],
             "infrastructure": ["threat_actor"]}'::jsonb, false, 'confirmed'),
          ('attributed-to-claim', 'Attribution claim (third-party asserted)', 'directed',
           '{"threat_actor": ["threat_actor"]}'::jsonb, false, 'suspected'),
          ('same-campaign', 'Participates in same campaign', 'undirected',
           '{"threat_actor": ["campaign"], "campaign": ["threat_actor"]}'::jsonb,
           false, 'confirmed')
        """
    )

    op.create_table(
        "relationship",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("src_type", sa.Text(), nullable=False),
        sa.Column("src_id", sa.Uuid(), nullable=False),
        sa.Column("dst_type", sa.Text(), nullable=False),
        sa.Column("dst_id", sa.Uuid(), nullable=False),
        sa.Column(
            "edge_type_id",
            sa.Uuid(),
            sa.ForeignKey("edge_type_registry.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Enum(name="confidence_tier", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "review_state",
            sa.Enum(name="review_state", create_type=False),
            nullable=False,
            server_default="pending",
        ),
        sa.Column(
            "reviewer_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        # 'rule:<id>' for rule-minted rows; user id for manual; claims record asserting_party.
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("asserting_party", sa.Text(), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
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
        # Rule-derived edges never exceed 'suspected' — analytical rule 1 at the schema level.
        sa.CheckConstraint(
            "created_by NOT LIKE 'rule:%' OR confidence = 'suspected'",
            name="ck_relationship_rule_tier_cap",
        ),
        sa.CheckConstraint(
            "NOT (src_type = dst_type AND src_id = dst_id)",
            name="ck_relationship_no_self_loop",
        ),
    )
    op.create_index("ix_relationship_src", "relationship", ["src_type", "src_id"])
    op.create_index("ix_relationship_dst", "relationship", ["dst_type", "dst_id"])
    op.create_index("ix_relationship_review_state", "relationship", ["review_state"])

    op.create_table(
        "relationship_evidence",
        sa.Column(
            "relationship_id",
            sa.Uuid(),
            sa.ForeignKey("relationship.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "evidence_id",
            sa.Uuid(),
            sa.ForeignKey("evidence.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )

    op.create_table(
        "suppression_signature",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("rule_id", sa.Text(), nullable=False),
        sa.Column("src_type", sa.Text(), nullable=False),
        sa.Column("src_id", sa.Uuid(), nullable=False),
        sa.Column("dst_type", sa.Text(), nullable=False),
        sa.Column("dst_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "rule_id", "src_type", "src_id", "dst_type", "dst_id",
            name="uq_suppression_signature_key",
        ),
    )


def downgrade() -> None:
    op.drop_table("suppression_signature")
    op.drop_table("relationship_evidence")
    op.drop_index("ix_relationship_review_state", table_name="relationship")
    op.drop_index("ix_relationship_dst", table_name="relationship")
    op.drop_index("ix_relationship_src", table_name="relationship")
    op.drop_table("relationship")
    op.drop_table("edge_type_registry")
    op.execute("DROP TYPE review_state")
    op.execute("DROP TYPE confidence_tier")
    op.execute("DROP TYPE edge_directionality")
