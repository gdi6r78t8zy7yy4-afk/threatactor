"""ATT&CK reference catalog (P3-02): attack_technique + attack_software.

Reference data, not analyst intelligence — provenance here is source_name + collected_at per
row (which release supplied it and when), distinct from the evidence/source lineage model.
Natural keys (T####(###) / S####) are unique so connector re-runs upsert instead of duplicating;
format CHECKs keep malformed ids out. TechniqueMapping (actor↔technique links with full
granularity) is Phase 4 and references these rows.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_attack_catalog"
down_revision: str | None = "0005_collection_run"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "attack_technique",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("technique_id", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("description", sa.Text),
        sa.Column("stix_version", sa.Text),
        sa.Column("deprecated", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("tactics", sa.ARRAY(sa.Text), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("platforms", sa.ARRAY(sa.Text), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("matrix", sa.Text, nullable=False, server_default="enterprise"),
        sa.Column("source_name", sa.Text, nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("technique_id", name="uq_attack_technique_id"),
        sa.CheckConstraint(
            "technique_id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'", name="ck_attack_technique_id_format"
        ),
    )
    op.create_index("ix_attack_technique_name", "attack_technique", ["name"])

    op.create_table(
        "attack_software",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("software_id", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("stix_type", sa.Text, nullable=False),
        sa.Column("stix_version", sa.Text),
        sa.Column("deprecated", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("is_family", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("source_name", sa.Text, nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("software_id", name="uq_attack_software_id"),
        sa.CheckConstraint("software_id ~ '^S[0-9]{4}$'", name="ck_attack_software_id_format"),
        sa.CheckConstraint(
            "stix_type in ('malware', 'tool')", name="ck_attack_software_type"
        ),
    )


def downgrade() -> None:
    op.drop_table("attack_software")
    op.drop_index("ix_attack_technique_name", table_name="attack_technique")
    op.drop_table("attack_technique")
