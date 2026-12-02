"""Mapping identity includes provenance (P5-02).

P4-01 deduped technique mappings on (actor, technique, tactic) — sound while the matrix only
needed "is this actor linked to this technique via this tactic". The two-channel matrix feed
(P5-02) needs an analyst-asserted and a rule-derived mapping for the same pair to coexist so a
cell can honestly show both channels. Provenance is therefore part of mapping identity: exact
duplicates (same basis included) remain rejected by the unique constraint, P4-01's 409 contract
unchanged for identical bodies.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018_mapping_identity_provenance"
down_revision: str | None = "0017_weight_sets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint("uq_technique_mapping_actor_tech_tactic", "technique_mapping", type_="unique")
    op.create_unique_constraint(
        "uq_technique_mapping_identity",
        "technique_mapping",
        ["actor_id", "technique_id", "tactic", "inference_basis"],
    )


def downgrade() -> None:
    # Collapsing back would silently merge provenance variants — refuse rather than pick one.
    op.drop_constraint("uq_technique_mapping_identity", "technique_mapping", type_="unique")
    op.create_unique_constraint(
        "uq_technique_mapping_actor_tech_tactic",
        "technique_mapping",
        ["actor_id", "technique_id", "tactic"],
    )
