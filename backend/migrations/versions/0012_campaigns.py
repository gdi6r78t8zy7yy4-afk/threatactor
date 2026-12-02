"""Campaign domain (P4-02): named operations + actor membership.

Names are unique case-insensitively (functional lower() index) so analyst typos can't fork a
campaign identity. Campaigns are never hard-deleted through the app — `is_active=false` is the
archive path, keeping historical links intact. The link table carries a note and who added it
(collected provenance); removing a link is allowed (membership changes), relinking is fine.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012_campaigns"
down_revision: str | None = "0011_technique_mapping"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "campaign",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    # Case-insensitive identity: 'Operation X' and 'operation x' are the same campaign.
    op.create_index(
        "uq_campaign_name_lower", "campaign", [sa.text("lower(name)")], unique=True
    )

    op.create_table(
        "actor_campaign",
        sa.Column(
            "campaign_id",
            sa.Uuid(),
            sa.ForeignKey("campaign.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "actor_id",
            sa.Uuid(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "added_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "added_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_actor_campaign_actor", "actor_campaign", ["actor_id"])


def downgrade() -> None:
    op.drop_index("ix_actor_campaign_actor", table_name="actor_campaign")
    op.drop_table("actor_campaign")
    op.drop_index("uq_campaign_name_lower", table_name="campaign")
    op.drop_table("campaign")
