# Operations Runbook

Operational procedures for the Threat Actor Analysis Platform. Sections are added as
capabilities land; each records what was actually executed, not what is theoretically possible.

## Backup & restore drill (P7-03)

### Why a drill and not just a backup job

A backup that has never been restored is a hope, not a backup. `scripts/backup-drill.sh`
proves the full chain — dump → restore into a fresh database → per-table row-count **and**
md5 checksum comparison over ordered full-row text — and exits non-zero on any mismatch.
Row counts alone would miss silent in-place UPDATEs; both tests in
`backend/tests/test_backup_drill.py` pin that the integrity gate actually fires (a deleted
row and an altered value are each detected).

### Running it

```bash
# full drill against the live dev database (source is read-only; target is created fresh)
scripts/backup-drill.sh threatactors

# options
SKIP_DUMP=1 scripts/backup-drill.sh SRC TGT   # re-verify an existing pair without re-dumping
KEEP_DUMP=1 ...                                # keep the dump file (path printed)
DROP_AFTER=1 ...                               # drop the drill target after success (hygiene)
```

Requirements: the compose stack up (`docker compose ps`), `.env` present. The script runs
`pg_dump`/`pg_restore`/`psql` **inside** the postgres container so client and server versions
always match, and uses `DROP DATABASE ... WITH (FORCE)` (PG16) so a stray session can never
hang the drill.

### Recorded run — 2026-12-03 against live dev database

```text
$ DROP_AFTER=1 bash scripts/backup-drill.sh threatactors
backup-drill: source=threatactors target=threatactors_drill
dumped 88529 bytes (custom format)
restored into threatactors_drill
CHECKSUMS MATCH (31 tables, 45 rows verified)
dropped drill target
backup-drill: OK
```

(Dev database is near-empty by design; the same script scales to production volumes —
the comparison query streams per-table aggregates rather than row data.)

### RPO note — honest current state

**There is no automated backup schedule.** Backups are manual-trigger only, so the realistic
RPO equals "time since someone last ran a dump" — potentially unbounded. Until a scheduler
exists (see KNOWN_ISSUES), operators should:

1. Run `scripts/backup-drill.sh <prod-db> KEEP_DUMP=1` before any schema migration or deploy;
2. Treat the kept dump path as sensitive material (full intelligence data, TLP applies);
3. A sensible starting cadence once automated is daily `pg_dump` + weekly restore drill —
   but that automation does not exist yet and must not be assumed in incident planning.

### Failure modes worth recognising

| symptom | meaning |
|---|---|
| `cannot list tables in X` | wrong database name / stack down |
| `pg_restore into T failed` | dump corrupt or version skew — do not trust prior dumps, re-dump |
| `integrity mismatch — table\|rows\|checksum diffs` | the diff names the exact tables; treat restore as unverified until clean |
| `comparison collapsed` | guard fired: compare query returned fewer rows than tables — script bug or catalog anomaly, never a data verdict |
