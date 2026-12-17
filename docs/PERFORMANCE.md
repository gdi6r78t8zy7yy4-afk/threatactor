# Performance Audit — P7-02 (2026-12-03)

> **Point-in-time note (2026-12-17):** Phase 7 snapshot. The schema and workload have moved
> on since (migrations 0022–0026; scheduled ingestion crons, backup sidecar + off-host
> replication, partition maintenance). Re-run `backend/scripts/perf_explain.py` before any
> performance-critical production decision at the P9-08 rehearsal.

Method: `backend/scripts/perf_explain.py` creates a scratch database, migrates to the state
**before** `0021_perf_indexes`, seeds deterministic synthetic data (seed 1337: 500 actors,
100 campaigns, ~800 actor↔campaign links, 6 000 relationships with one hub actor, 800 CVEs,
3 000 kill-chain observations), runs each hot-path query three times under
`EXPLAIN (ANALYZE, BUFFERS)` taking the best of three, applies the perf migration and re-runs.
All numbers below are transcribed from one real run of that script — not paraphrased, not
smoothed. Re-run any time against the local compose Postgres:

```bash
cd backend && .venv/bin/python scripts/perf_explain.py
```

## Results (before → after 0021_perf_indexes)

| query | before ms | after ms | delta | new index used |
|---|---|---|---|---|
| graph_expansion (hub actor) | 0.17 | 0.18 | +2% | none |
| correlation_candidates (full join) | 0.33 | 0.30 | −6% | none |
| campaign_timeline_aggregation | 0.94 | 0.95 | +1% | none |
| targeting_summary (unfiltered) | 0.47 | 0.52 | +9% | none |
| **targeting_summary (sector=Financial)** | 0.68 | 0.55 | **−20%** | `ix_actor_target_kind_value` |
| **vuln_overview page 1** | 0.18 | 0.02 | **−89%** | `ix_known_vulnerability_date_added` |
| top_actors_by_activity (control — no new index) | 0.94 | 1.02 | +9% | none |
| actor_search q='14' (ILIKE contains) | 0.19 | 0.21 | +11% | none |

Every query is sub-millisecond at this scale; the control row moved +9%, which calibrates how
much of any single-digit delta above is measurement noise rather than signal. The two bolded
rows are the only changes that exceed that noise floor — and both show the new index in the
plan, so they are attributable, not coincidental.

## What each delivered index does

**`ix_known_vulnerability_date_added (date_added DESC, cve_id ASC)`** — matches the vuln
overview `ORDER BY` exactly, so page 1 streams from the index instead of sorting the table:

```
Limit  (cost=0.28..4.90 rows=50 width=81) (actual time=0.005..0.013 rows=50 loops=1)
->  Index Scan using ix_known_vulnerability_date_added on known_vulnerability v
```

**`ix_actor_target_kind_value (target_kind, value)`** — the sector-filtered targeting summary
EXISTS-probes this pair; −20% at seed scale and the only index the planner picks for that shape:

```
Sort  (cost=16686.99..16687.31 rows=130 width=49) (actual time=0.504..0.506 rows=65 loops=1)
index-used: ['ix_actor_target_kind_value']
```

**`ix_threat_actor_name_trgm USING gin (name gin_trgm_ops)`** — **no measured improvement at
seed scale**: with 500 actors the planner correctly prefers a sequential scan (+11% is noise).
It is kept as growth insurance for the real search predicate (`name ILIKE '%q%' OR EXISTS
alias ILIKE`), mirroring the existing `ix_actor_alias_trgm` precedent. Honest status: inferred
benefit at larger scale, not observed benefit today. Write cost of one small GIN on a 500-row
table is negligible; if actor counts stay in the hundreds it could be dropped without loss.

## What the audit disproved (index candidates rejected)

- **`actor_campaign(campaign_id)`** — initially believed a gap ("only actor_id was indexed").
  Wrong: the table's PRIMARY KEY is `(campaign_id, actor_id)`, whose btree already covers every
  campaign-side lookup as a prefix. Removed from the migration before merge; no standalone index.
- **`killchain_observation(subject_type, subject_id, created_at)`** — `ix_killchain_obs_subject`
  already covers the join predicate and the top-actors control query measured unchanged.

## Pagination caps (verified, not changed)

Every list endpoint enforces an upper bound server-side (`limit le=100..500` depending on
endpoint). Pinned by `tests/test_perf_indexes.py::test_every_list_endpoint_refuses_limit_over_cap`
— over-cap requests get 422 at the boundary. This probe was green-on-arrival: caps existed;
they are now regression-locked.

## Index existence is CI-enforced

`tests/test_perf_indexes.py` asserts all three indexes against `pg_indexes` after
`alembic upgrade head`, so a future migration that drops one fails CI rather than degrading
silently in production. Migration reversibility (upgrade → downgrade −1 → re-upgrade) verified:
exit codes 0/0/0.
