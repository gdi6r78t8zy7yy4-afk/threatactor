"""Widget registry + per-user dashboard layout (P5-04).

The widget registry is seeded by migration rather than app boot so the API can validate
layout writes against a stable, versioned catalogue — dashboards must survive deploys and
the server must refuse tiles for widgets that do not exist. Layouts are per-user JSONB with
an integer version for optimistic concurrency (ADR-013: no silent last-write-wins).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0019_dashboard_layout"
down_revision: str | None = "0018_mapping_identity_provenance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "widget_definition",
        sa.Column("key", sa.Text(), primary_key=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("default_w", sa.Integer(), nullable=False, server_default="4"),
        sa.Column("default_h", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("schema_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "config", JSONB(astext_type=sa.Text()), nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.create_table(
        "user_dashboard_layout",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "layout", JSONB(astext_type=sa.Text()), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default="0"),
    )

    # Core dashboard widgets the Phase 5 UI renders. config carries render hints only —
    # never data policy; TLP filtering stays in the feeds themselves.
    op.execute(
        """
        INSERT INTO widget_definition (key, title, description) VALUES
          ('collection-status', 'Collection Status',
           'Connector run health and freshness per source'),
          ('pending-edges', 'Pending Relationships',
           'Relationship edges awaiting analyst review'),
          ('recent-campaigns', 'Recent Campaigns',
           'Most recently active campaigns with actor involvement'),
          ('top-actors', 'Top Actors',
           'Highest-priority actors by dimension breakdown')
        """
    )


def downgrade() -> None:
    op.drop_table("user_dashboard_layout")
    op.drop_table("widget_definition")
