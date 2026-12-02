"""Report domain (P6-01).

Sections live in JSONB because their shape evolves with the content model (references arrive
in P6-02, TLP filtering in P6-03) — but the section *kind* vocabulary is enforced at the API
boundary so readers never receive unlabelled intelligence. Published reports are frozen by
service rule; published_at records when distribution became possible.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0020_reports"
down_revision: str | None = "0019_dashboard_layout"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE TYPE report_type AS ENUM ('strategic', 'operational', 'tactical')")
    op.execute("CREATE TYPE report_status AS ENUM ('draft', 'published')")

    op.create_table(
        "report",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("report_type", sa.Enum(name="report_type", create_type=False), nullable=False),
        # tlp_marking reused from 0001 — one TLP vocabulary across the platform.
        sa.Column("tlp", sa.Enum(name="tlp_marking", create_type=False), nullable=False),
        sa.Column(
            "status", sa.Enum(name="report_status", create_type=False),
            nullable=False, server_default="draft",
        ),
        sa.Column(
            "body", JSONB(astext_type=sa.Text()), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
    )


def downgrade() -> None:
    op.drop_table("report")
    op.execute("DROP TYPE report_status")
    op.execute("DROP TYPE report_type")
