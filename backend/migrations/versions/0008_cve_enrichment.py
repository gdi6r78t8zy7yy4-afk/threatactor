"""cve_enrichment (P3-04): per-field source lineage for CVE scoring.

Two independent field groups — CVSS (NVD) and EPSS (FIRST) — each with its own source_name +
collected_at so analysts can always answer "which connector supplied this number, when". A
connector upserting one group must never null the other; that property is enforced by the
per-group ON CONFLICT SET lists and proven in tests. No FK to known_vulnerability: enrichment
is keyed purely by CVE id so any CVE can be scored, KEV-listed or not.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_cve_enrichment"
down_revision: str | None = "0007_vuln_advisory"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cve_enrichment",
        sa.Column("id", sa.Uuid, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("cve_id", sa.Text, nullable=False),
        sa.Column("cvss_vector", sa.Text),
        sa.Column("cvss_score", sa.Double),
        sa.Column("cvss_source", sa.Text),
        sa.Column("cvss_collected_at", sa.DateTime(timezone=True)),
        sa.Column("epss", sa.Double),
        sa.Column("epss_percentile", sa.Double),
        sa.Column("epss_source", sa.Text),
        sa.Column("epss_collected_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("cve_id", name="uq_cve_enrichment_cve"),
        sa.CheckConstraint(
            "cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name="ck_cve_enrichment_cve_format"
        ),
        sa.CheckConstraint("cvss_score >= 0 AND cvss_score <= 10", name="ck_cvss_score_range"),
        sa.CheckConstraint(
            "epss >= 0 AND epss <= 1 AND epss_percentile >= 0 AND epss_percentile <= 1",
            name="ck_epss_range",
        ),
    )


def downgrade() -> None:
    op.drop_table("cve_enrichment")
