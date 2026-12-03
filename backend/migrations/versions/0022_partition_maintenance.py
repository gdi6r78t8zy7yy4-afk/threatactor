"""P8-01 (KI-005): idempotent partition maintenance function for audit_log + collection_run.

Both tables are monthly range-partitioned with a fixed window ending 2027-12 plus a DEFAULT
catch-all — inserts never fail, but post-window rows silently pile into the default partition
and pruning dies. ensure_future_partitions(months_ahead) creates any missing monthly partitions
from the current month forward; the arq worker calls it daily (app.workers.jobs).

Naming matches 0002/0005 exactly (<table>_YYYY_MM), so existing partitions are no-ops.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0022_partition_maintenance"
down_revision: str | None = "0021_perf_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION ensure_future_partitions(months_ahead integer DEFAULT 3)
        RETURNS void LANGUAGE plpgsql AS $fn$
        DECLARE
            tbl  text;
            m    date;
            pname text;
        BEGIN
            IF months_ahead < 0 THEN
                RAISE EXCEPTION 'months_ahead must be >= 0, got %', months_ahead;
            END IF;
            FOREACH tbl IN ARRAY ARRAY['audit_log', 'collection_run'] LOOP
                FOR i IN 0..months_ahead LOOP
                    m := (date_trunc('month', now()) + make_interval(months => i))::date;
                    pname := tbl || '_' || to_char(m, 'YYYY_MM');
                    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = pname) THEN
                        BEGIN  -- guard the TOCTOU window: a concurrent caller may win the race
                            EXECUTE format(
                                'CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                                pname, tbl,
                                to_char(m, 'YYYY-MM-01'),
                                to_char(m + interval '1 month', 'YYYY-MM-01')
                            );
                        EXCEPTION WHEN duplicate_table THEN NULL;
                        END;
                    END IF;
                END LOOP;
            END LOOP;
        END
        $fn$
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS ensure_future_partitions(integer)")
