"""Vulnerability + advisory reference tables (P3-03).

known_vulnerability: CISA KEV entries — real-world exploitation is the signal; CVE format CHECK
and unique natural key give connector idempotency. advisory: CISA cybersecurity advisories keyed
by their published advisory id. Both carry per-row source_name + collected_at provenance, same
reference-data model as the ATT&CK catalog (0006).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_vuln_advisory"
down_revision: str | None = "0006_attack_catalog"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "known_vulnerability",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("cve_id", sa.Text, nullable=False),
        sa.Column("vendor", sa.Text),
        sa.Column("product", sa.Text),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("date_added", sa.Date, nullable=False),
        sa.Column("due_date", sa.Date),
        sa.Column("ransomware", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("source_name", sa.Text, nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("cve_id", name="uq_known_vulnerability_cve"),
        sa.CheckConstraint(
            "cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name="ck_known_vulnerability_cve_format"
        ),
    )

    op.create_table(
        "advisory",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("advisory_id", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("url", sa.Text),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("source_name", sa.Text, nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("advisory_id", name="uq_advisory_id"),
    )


def downgrade() -> None:
    op.drop_table("advisory")
    op.drop_table("known_vulnerability")
