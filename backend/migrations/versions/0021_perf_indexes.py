"""Hot-path indexes from the P7-02 EXPLAIN audit (docs/PERFORMANCE.md).

Three gaps, each tied to a query that actually runs in production paths (docs/PERFORMANCE.md):
- actor_target(target_kind, value): targeting aggregation groups on this pair and the sector
  filter EXISTS-probes it; the per-actor unique constraint does not help either shape.
- known_vulnerability(date_added DESC, cve_id ASC): matches the vuln overview ORDER BY exactly,
  so the feed streams from the index instead of sorting every page.
- threat_actor.name gin_trgm: actor search is ILIKE '%q%'; aliases had trgm, the primary column
  did not (pg_trgm already enabled by 0003).

Deliberately NOT included (measured/verified during the audit, not guessed):
- actor_campaign(campaign_id): the table's PRIMARY KEY is (campaign_id, actor_id) — its btree
  already covers every campaign-side lookup as a prefix; a standalone index would be dead weight.
- killchain_observation: ix_killchain_obs_subject already covers the join predicate; adding
  created_at measured no improvement at seeded scale.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0021_perf_indexes"
down_revision: str | None = "0020_reports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "ix_actor_target_kind_value", "actor_target", ["target_kind", "value"], unique=False
    )
    op.execute(
        "CREATE INDEX ix_known_vulnerability_date_added"
        " ON known_vulnerability (date_added DESC, cve_id ASC)"
    )
    op.execute(
        "CREATE INDEX ix_threat_actor_name_trgm ON threat_actor USING gin (name gin_trgm_ops)"
    )


def downgrade() -> None:
    op.drop_index("ix_threat_actor_name_trgm", table_name="threat_actor")
    op.drop_index("ix_known_vulnerability_date_added", table_name="known_vulnerability")
    op.drop_index("ix_actor_target_kind_value", table_name="actor_target")
