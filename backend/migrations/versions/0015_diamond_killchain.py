"""Diamond Model instances + Kill Chain observations (P4-05).

Diamond instances are point-in-time analyses of one investigation thread, chained via
previous_instance_id as the picture evolves; role links attach entities to diamond corners
(many per corner — a campaign may field several infrastructure elements). Confidence reuses
the P4-03 confidence_tier enum.

Kill Chain observations deliberately model 'absent' and 'unassessable' as first-class states:
what we could not see, and why, is intelligence-grade information (analytical rule 3 — facts
vs collection gaps).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015_diamond_killchain"
down_revision: str | None = "0014_correlation_rules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE diamond_role AS ENUM "
        "('adversary', 'capability', 'infrastructure', 'victim')"
    )
    op.execute(
        "CREATE TYPE kc_stage AS ENUM ('reconnaissance', 'weaponization', 'delivery',"
        " 'exploitation', 'installation', 'command-and-control', 'actions-on-objectives')"
    )
    op.execute(
        "CREATE TYPE kc_observation_state AS ENUM ('observed', 'absent', 'unassessable')"
    )

    op.create_table(
        "diamond_instance",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("thread_id", sa.Uuid(), nullable=False),
        sa.Column(
            "previous_instance_id",
            sa.Uuid(),
            sa.ForeignKey("diamond_instance.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "confidence",
            sa.Enum(name="confidence_tier", create_type=False),
            nullable=False,
        ),
        sa.Column("complexity", sa.Integer(), nullable=False),
        sa.Column("multi_stage", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("extension", sa.Text(), nullable=True),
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
        sa.CheckConstraint("complexity BETWEEN 1 AND 5", name="ck_diamond_complexity_range"),
    )
    op.create_index("ix_diamond_instance_thread", "diamond_instance", ["thread_id"])

    op.create_table(
        "diamond_role_link",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "instance_id",
            sa.Uuid(),
            sa.ForeignKey("diamond_instance.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "role",
            sa.Enum(name="diamond_role", create_type=False),
            nullable=False,
        ),
        sa.Column("entity_type", sa.Text(), nullable=False),
        sa.Column("entity_id", sa.Uuid(), nullable=False),
        sa.UniqueConstraint(
            "instance_id", "role", "entity_type", "entity_id", name="uq_diamond_role_link"
        ),
    )

    op.create_table(
        "killchain_observation",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("subject_type", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column(
            "stage",
            sa.Enum(name="kc_stage", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "observation_state",
            sa.Enum(name="kc_observation_state", create_type=False),
            nullable=False,
        ),
        sa.Column("observability_note", sa.Text(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uncertainty", sa.Text(), nullable=True),
        sa.Column("defensive_intervention", sa.Text(), nullable=True),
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
        sa.CheckConstraint(
            "first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen",
            name="ck_killchain_observation_seen_order",
        ),
    )
    op.create_index(
        "ix_killchain_obs_subject", "killchain_observation", ["subject_type", "subject_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_killchain_obs_subject", table_name="killchain_observation")
    op.drop_table("killchain_observation")
    op.drop_table("diamond_role_link")
    op.drop_index("ix_diamond_instance_thread", table_name="diamond_instance")
    op.drop_table("diamond_instance")
    op.execute("DROP TYPE kc_observation_state")
    op.execute("DROP TYPE kc_stage")
    op.execute("DROP TYPE diamond_role")
