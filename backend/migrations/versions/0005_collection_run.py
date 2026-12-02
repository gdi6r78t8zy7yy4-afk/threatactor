"""collection_run: connector execution log (P3-01), monthly range-partitioned like audit_log.

One row per run: start state 'running' written before work begins, exactly one terminal state
(success/partial/failed) with counts and a bounded error summary. Partition window mirrors the
audit table; DEFAULT partition guarantees no run record is ever dropped.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0005_collection_run"
down_revision: str | None = "0004_evidence_assessment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _months() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    year, month = 2026, 1
    while (year, month) <= (2027, 12):
        start = f"{year:04d}-{month:02d}-01"
        ny, nm = (year + 1, 1) if month == 12 else (year, month + 1)
        end = f"{ny:04d}-{nm:02d}-01"
        out.append((start, end))
        year, month = ny, nm
    return out


def upgrade() -> None:
    op.execute("CREATE TYPE run_status AS ENUM ('running', 'success', 'partial', 'failed')")
    op.execute(
        """
        CREATE TABLE collection_run (
            id uuid DEFAULT gen_random_uuid(),
            connector text NOT NULL,
            status run_status NOT NULL DEFAULT 'running',
            started_at timestamptz NOT NULL DEFAULT now(),
            finished_at timestamptz,
            records_ingested integer NOT NULL DEFAULT 0 CHECK (records_ingested >= 0),
            error_summary text,
            trigger text NOT NULL DEFAULT 'scheduled',
            PRIMARY KEY (id, started_at)
        ) PARTITION BY RANGE (started_at)
        """
    )
    for start, end in _months():
        name = f"collection_run_{start[:7].replace('-', '_')}"
        op.execute(
            f"CREATE TABLE {name} PARTITION OF collection_run "
            f"FOR VALUES FROM ('{start}') TO ('{end}')"
        )
    op.execute("CREATE TABLE collection_run_default PARTITION OF collection_run DEFAULT")
    op.execute(
        "CREATE INDEX ix_collection_run_connector_started ON collection_run (connector, started_at)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE collection_run")
    op.execute("DROP TYPE run_status")
