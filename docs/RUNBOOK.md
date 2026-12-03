# Operations Runbook

Operational procedures for the Threat Actor Analysis Platform. Every section records what
was actually executed, not what is theoretically possible. Prerequisites: Docker with
compose v2, `make`, `git`; copy `.env.example` → `.env` and fill secrets (`openssl rand -hex 32`).
All host ports bind to 127.0.0.1 only — never expose this stack directly to a network.

## Start / stop

```bash
make api worker          # build + start postgres, redis, API, arq worker (dev stack)
docker compose ps        # all four services should report (healthy)
make frontend            # Vite dev server (separate process, port 5173)

docker compose down      # stop; volumes (pg-data, redis-data) persist
docker compose down -v   # DESTRUCTIVE — also deletes database + redis data
```

Ports come from `.env` (`POSTGRES_PORT`, `REDIS_PORT`, `API_PORT`). The API readiness probe
is `/api/v1/readyz` (checks DB connectivity); liveness is `/api/v1/healthz`. The worker's
healthcheck proves the arq process is alive and talking to Redis.

## Migrations & demo data

```bash
make migrate             # alembic upgrade head — runs INSIDE the api container
make seed-demo           # fictional demo users/actors/campaigns (idempotent)
```

> **After adding a NEW migration:** the image bakes `migrations/`, so rebuild first —
> `docker compose build api worker && docker compose up -d api worker` — then `make migrate`.
> Without the rebuild, alembic inside the container only sees the old asset set (silent no-op).

`make seed-demo` creates one user per role plus fictional content so dashboards/graphs render:

| email | role | password |
|---|---|---|
| `demo-admin@acme.example` | admin | generated at seed time, printed once to stderr |
| `demo-analyst@acme.example` | analyst | same run-time password for all three users |
| `demo-reader@acme.example` | reader | (nothing is committed — KI-010) |

Since P8-05 there is **no default demo password anywhere in the repo**. `make seed-demo`
generates a random one when `DEMO_PASSWORD` is unset and prints it once; set
`DEMO_PASSWORD=... make seed-demo` to choose your own. Re-running force-sets the new password
on existing demo users, so re-seeding an old dev stack keeps it loginable. The seeder still
refuses to run when `ENVIRONMENT=production`. Never seed a production or internet-reachable
database.

> Honest history: until P7-04 the backend image shipped neither `alembic.ini` nor
> `migrations/`, so `make migrate` had **never worked** — every phase migrated via host-side
> alembic against 127.0.0.1, and the live dev DB silently sat at revision `0002` while tests
> (which use fresh scratch databases) stayed green. The P7-04 clean-clone run caught it; the
> image now ships migration assets and a test pins that contract
> (`test_seed_demo.py::test_dockerfile_ships_migration_and_script_assets`). Symptom if it ever
> regresses: `FAILED: No 'script_location' key found in configuration`.

## Clean-clone deploy verification (P7-04)

`scripts/clean-clone-test.sh` proves a fresh clone can be operated end to end: clones tracked
files only into a temp dir, generates `.env` from `.env.example` with unique ports + random
secrets, starts an isolated stack (`COMPOSE_PROJECT_NAME=threatactors-clone`, never touches the
dev stack), then runs the documented flow verbatim — `make migrate` → `make seed-demo` →
healthz/readyz green → real login as demo-analyst → actors list non-empty. Teardown is automatic
(`down -v`). Requires a clean working tree (it tests exactly what ships).

Recorded run — 2026-12-03:

```text
=== clone (tracked files only) → /var/folders/.../threatactors-clone.O69l3Z/repo
cloned eec3cb5
=== generate .env from .env.example (unique ports, random secrets)
=== compose up --build (isolated stack; dev stack untouched)
=== make migrate
=== make seed-demo
seed_demo: demo content ensured (3 users, 4 actors, 2 campaigns, 3 relationships)
seed_demo: DEMO credentials only — log in as demo-*@acme.example with the run-time password
[transcript recorded pre-P8-05; seeder no longer echoes passwords and the old committed default is removed]
=== healthz/readyz green
healthz + readyz: 200
=== login probe (demo-analyst) + actors list non-empty
login OK; /api/v1/actors total=4
=== teardown (down -v, temp dir removed by trap)
clean-clone: PASS — fresh clone → up → migrate → seed → healthz green → API serves demo data
```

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

(That run predates the dev DB reaching migration head — table count is now higher; the same
command re-run verifies whatever schema level you are on. The comparison query streams
per-table aggregates rather than row data, so it scales to production volumes.)

### Scheduled backups (KI-020, P7-05)

Capture is automated via an opt-in sidecar — it does **not** join the default stack:

```bash
docker compose --profile backups up -d   # starts immediately-dumping loop (daily by default)
BACKUP_INTERVAL_SECONDS=3600 BACKUP_KEEP_COUNT=48 docker compose --profile backups up -d
docker compose exec backups ls -l /dumps  # dumps land in the backup-dumps volume
```

The sidecar runs `pg_dump` inside the same pinned postgres image (version match), stages each
dump to `.partial` then `mv`s atomically, and prunes by count (`BACKUP_KEEP_COUNT`, default 14).
Verified live 2026-12-03: first dump written immediately (244 KB), `pg_restore --list` validates
the archive. **Honest scope:** this automates capture only — restore verification stays on-demand
(`scripts/backup-drill.sh`), there is no alerting on failed runs yet, and `/dumps` is a local
volume: an off-host copy remains operator duty before this counts as disaster recovery.

### RPO note — honest current state

**Capture is automated (P7-05), verification and off-host copies are not.** With the `backups`
profile running, realistic RPO is ≤ one dump interval; without it, backups are manual-trigger
only. Incident planning must assume: dumps exist only on the same host volume as the database,
no alerting fires when a dump fails, and no restore has been verified automatically. Operators
should still:

1. Run `scripts/backup-drill.sh <prod-db> KEEP_DUMP=1` before any schema migration or deploy;
2. Treat kept dumps and `/dumps` as sensitive material (full intelligence data, TLP applies);
3. Copy recent dumps off-host on whatever cadence the agreed RPO demands — nothing does this yet.

### Failure modes worth recognising

| symptom | meaning |
|---|---|
| `cannot list tables in X` | wrong database name / stack down |
| `pg_restore into T failed` | dump corrupt or version skew — do not trust prior dumps, re-dump |
| `integrity mismatch — table\|rows\|checksum diffs` | the diff names the exact tables; treat restore as unverified until clean |
| `comparison collapsed` | guard fired: compare query returned fewer rows than tables — script bug or catalog anomaly, never a data verdict |

## Connector configuration

Connectors (MISP, MITRE ATT&CK STIX, NVD, CISA KEV/advisories, EPSS) are triggered per-run via
`POST /api/v1/collection-runs/<name>/trigger` — **admin only**. Since P8-07 the trigger is
queued, not inline: it inserts a `collection_run` row with status `queued`, enqueues an arq job
and returns **202** immediately. The worker container then adopts the row (`running`) and drives
it to `success` / `partial` / `failed`; watch transitions via `GET /api/v1/collection-runs`.

Operational consequences:
- **The worker must be running** for a trigger to execute — no consumer means the row stays
  `queued` (and blocks further triggers for that source). Check `docker compose ps worker`.
- One active run per connector: triggering while another is queued/running returns **409**.
- If redis was down at trigger time the API marks its own queued row `failed` and answers **503**
  — no orphaned rows; safe to retry.
- A worker killed mid-run leaves a stale `running` row that blocks the source until reconciled:
  `UPDATE collection_run SET status='failed', finished_at=now(), error_summary='worker lost' WHERE id='<id>';`
- MISP requires `MISP_URL` + `MISP_API_KEY` in the environment of BOTH api (config probe) and
  worker (execution); a missing pair surfaces as 409 at trigger time. Never commit or log them.

## Common failures & workarounds (incl. open KNOWN_ISSUES)

| symptom | cause / workaround | status |
|---|---|---|
| Endpoints 500 but healthz green, fresh-ish stack | DB behind schema head — run `make migrate`; if it fails with `No 'script_location' key`, the image regressed (see Migrations note) | fixed P7-04; watch for regression |
| Login returns 422 `csrf_missing` on a state-changing call | Cookie-auth mutation without `X-CSRF-Token` header — frontend handles this; curl/scripts must replay the `csrf_token` cookie as that header | by design (ADR-009) |
| Login 429 after repeated failures | Auth rate limiting per email+window — wait for window expiry or clear `login:rl:*` keys in redis | by design |
| No recent dumps despite `backups` profile | Sidecar not running (`docker compose --profile backups ps`) or pg_dump failed — check `docker compose logs backups`; run drill manually meanwhile | KI-020 mitigated, open (no alerting) |
| Session cookie captured / token replay window | Access tokens are short-lived but there is a bounded rebinding window for stolen cookies; ports bind 127.0.0.1 only, so exploitation needs local access | KI-019 accepted risk (P7-05 triage) |
| Audit/collection_run rows piling into `*_default` partition after 2027-12 | Automated since P8-01: worker cron calls `ensure_future_partitions(3)` daily (03:15 UTC). Manual catch-up if the worker was down for months: `SELECT ensure_future_partitions(N);`. Inserts NEVER failed — DEFAULT partitions absorb them; check with `SELECT count(*) FROM audit_log_default` growth | KI-005 closed P8-01 |
| Refresh rate limiting wrong when behind a proxy (all clients share one bucket, or spoofed XFF minting buckets) | Set `TRUSTED_PROXY_HOPS=N` where N = exactly the proxy hops you own (1 for a single nginx). Default 0 ignores XFF entirely. Garbage in the chain falls back to socket IP — never a bypass. Wrong N = rate-limit bypass; see .env.example warning | KI-007 closed P8-04 |
| `duplicate key value violates unique constraint` on ingest retry | Connector idempotency keys working as intended — inspect the `collection_run`, do not delete constraints | by design |
| Trigger returns 202 but run never progresses past `queued` (or a source is stuck "already queued or running") | No worker consuming the queue (`docker compose ps worker`, `logs worker`) — start it; for a stale `running` row from a killed worker, reconcile with the UPDATE shown in Connector configuration | KI-016 closed P8-07 |
| Redis "database index out of range" in tests | Test suites use per-module DB indexes; compose redis runs `--databases 32` — keep that flag if recreating | fixed P5-04 |
