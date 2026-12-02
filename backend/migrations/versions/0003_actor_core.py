"""Actor core domain (P2-01): threat actors, aliases with provenance, external IDs,
motivations, targeting, capabilities.

Vocabulary enforcement is DB-level (ARCHITECTURE §4): motivation_status reuses the baseline
enum; target_kind and tier_confidence are native Postgres enums. Aliases carry mandatory
source_name provenance. Search support: pg_trgm GIN on alias text; btree on external_id
lookup pairs. Actors archive via is_active — never hard-deleted (entity-resolution rule).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_actor_core"
down_revision: str | None = "0002_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute(
        "CREATE TYPE target_kind AS ENUM ('sector', 'country', 'organization')"
    )

    op.create_table(
        "threat_actor",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
    )
    # Case-insensitive uniqueness: 'Fancy Bear' and 'fancy bear' are the same actor.
    op.execute(
        "CREATE UNIQUE INDEX u_threat_actor_name_lower ON threat_actor (lower(name))"
    )

    op.create_table(
        "actor_alias",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("alias", sa.Text(), nullable=False),
        # Provenance is mandatory: every alias records where it came from (analytical rule 4).
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "collected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
        ),
        sa.UniqueConstraint("actor_id", "alias", name="u_actor_alias_per_actor"),
    )
    op.execute(
        "CREATE INDEX ix_actor_alias_trgm ON actor_alias USING gin (alias gin_trgm_ops)"
    )

    op.create_table(
        "external_id",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scheme", sa.Text(), nullable=False),  # e.g. mitre-attack, misp-event
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("url", sa.Text(), nullable=True),
        sa.UniqueConstraint("actor_id", "scheme", "value", name="u_external_id_per_actor"),
    )
    op.create_index(
        "ix_external_id_scheme_value", "external_id", ["scheme", "value"]
    )

    op.create_table(
        "actor_motivation",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("motivation", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(name="motivation_status", create_type=False),
            nullable=False,
            server_default="unknown",
        ),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.UniqueConstraint("actor_id", "motivation", name="u_actor_motivation_per_actor"),
    )

    op.create_table(
        "actor_target",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_kind", sa.Enum(name="target_kind", create_type=False), nullable=False
        ),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.UniqueConstraint("actor_id", "target_kind", "value", name="u_actor_target_per_actor"),
    )

    op.create_table(
        "actor_capability",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "actor_id",
            sa.UUID(),
            sa.ForeignKey("threat_actor.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "tier_confidence",
            sa.Enum(name="tier_confidence", create_type=False),
            nullable=False,
            server_default="suspected",
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    for table in (
        "actor_capability",
        "actor_target",
        "actor_motivation",
        "external_id",
        "actor_alias",
        "threat_actor",
    ):
        op.drop_table(table)
    op.execute("DROP TYPE target_kind")
