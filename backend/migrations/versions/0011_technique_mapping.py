"""TechniqueMapping (P4-01): actor ↔ ATT&CK technique links at exact-row granularity.

A mapping references ONE catalog row — mapping parent T1021 must never imply children like
T1021.004, so nothing here expands ids. Display name and matrix are snapshotted at mapping
time: later catalog updates (renames, deprecations) must not silently rewrite history; the
current catalog row is joined only to flag `stale` on read (deprecated techniques), never to
mutate stored values.

Evidence links live in a join table so a mapping can cite multiple evidence rows and each
evidence keeps its provenance trail. Uniqueness is per (actor, technique, tactic): the same
technique under a different tactic is a legitimate distinct observation.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_technique_mapping"
down_revision: str | None = "0010_entity_candidates"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE inference_basis AS ENUM ('analyst', 'source-asserted', 'rule-derived')"
    )

    op.create_table(
        "technique_mapping",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.Uuid(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "technique_id",
            sa.Text(),
            sa.ForeignKey("attack_technique.technique_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        # Snapshots taken at mapping time — history stays interpretable after catalog updates.
        sa.Column("technique_name", sa.Text(), nullable=False),
        sa.Column("matrix", sa.Text(), nullable=False),
        sa.Column("tactic", sa.Text(), nullable=False),
        sa.Column(
            "inference_basis",
            sa.Enum(name="inference_basis", create_type=False),
            nullable=False,
            server_default="analyst",
        ),
        sa.Column(
            "author_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "actor_id", "technique_id", "tactic", name="uq_technique_mapping_actor_tech_tactic"
        ),
    )
    op.create_index("ix_technique_mapping_actor", "technique_mapping", ["actor_id"])

    op.create_table(
        "technique_mapping_evidence",
        sa.Column(
            "mapping_id",
            sa.Uuid(),
            sa.ForeignKey("technique_mapping.id", ondelete="CASCADE"),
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
    op.drop_table("technique_mapping_evidence")
    op.drop_index("ix_technique_mapping_actor", table_name="technique_mapping")
    op.drop_table("technique_mapping")
    op.execute("DROP TYPE inference_basis")
