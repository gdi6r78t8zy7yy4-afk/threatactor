# Operations Runbook

Operational procedures for the Threat Actor Analysis Platform. Every section records what
was actually executed, not what is theoretically possible. Prerequisites: Docker with
compose v2, `make`, `git`; copy `.env.example` → `.env` and fill secrets (`openssl rand -hex 32`).
All host ports bind to 127.0.0.1 only — never expose this stack directly to a network.

## Start / stop

Full initiation sequence (development stack):

```bash
# 1. Configure — copy the example env and fill EVERY required secret (no defaults;
#    compose fails by name if any is missing — the P1-01 contract). Generate with:
#    openssl rand -hex 32
cp .env.example .env && chmod 600 .env
#    Required: JWT_SECRET, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB,
#    REDIS_PASSWORD, CTI_API_DB_PASSWORD, CTI_WORKER_DB_PASSWORD,
#    CTI_MIGRATE_DB_PASSWORD  (P9-03 least-privilege DB roles — see "Database roles
#    & secrets" below), RESTIC_PASSWORD (P9-04 off-host backups — the .env.example
#    placeholder is NOT a secret; replace it before enabling the offhost profile).

# 2. Start the stack
make api worker           # build + start postgres, redis, API (:8000), arq worker
docker compose ps         # all four services report (healthy)

# 3. Migrate + demo data (first start; migrations are two-stage — next section)
make migrate
make seed-demo            # random demo password printed once (nothing committed — KI-010)

# 4. Verify
./scripts/compose-smoke.sh   # healthchecks + /readyz + queue round-trip verification
./scripts/ops-status.sh      # one-command ops summary (or `make ops-status`) — "Daily check"

# 5. Frontend (separate process, :5173)
make frontend
```

Ports come from `.env` (`POSTGRES_PORT`, `REDIS_PORT`, `API_PORT`). The API readiness probe
is `/api/v1/readyz` (checks DB connectivity); liveness is `/api/v1/healthz`. The worker's
healthcheck proves the arq process is alive and talking to Redis — the same key the
`worker-heartbeat` ops signal reads.

Optional profiles (never started by a plain `up`): `--profile backups` (scheduled dump +
restore-drill sidecar) and `--profile offhost` (encrypted off-host replication — needs
`RESTIC_PASSWORD` + the SeaweedFS test target or production S3 config; see "Off-host
replication"). Production TLS edge: `make prod-up` / `make proxy-smoke` — see "TLS edge /
reverse proxy".

```bash
docker compose down      # stop; volumes (pg-data, redis-data) persist
docker compose down -v   # DESTRUCTIVE — also deletes database + redis data
```

## Migrations & demo data

```bash
make migrate             # TWO-STAGE (P9-03): stage 1 = owner-side role bootstrap
                         # (backend/scripts/bootstrap_db_roles.py, idempotent); stage 2 =
                         # alembic upgrade head as cti_migrate via the profile-gated one-shot
                         # `migrate` compose service. Migrations NEVER run in the api container
                         # (it runs as cti_api — DML only). Idempotent + safe to re-run.
make seed-demo           # fictional demo users/actors/campaigns (idempotent; refuses
                         # ENVIRONMENT=production)
```

The full role model (cti_api / cti_worker / cti_migrate, permission matrix, password rotation)
is in "Database roles & secrets" below.

> **After adding a NEW migration:** the image bakes `migrations/`, so rebuild first —
> `docker compose build api worker && docker compose up -d api worker` — then `make migrate`.
> Without the rebuild, the migrate service only sees the old asset set (silent no-op).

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

## Database roles & secrets (P9-03 — ADR-028 decision 6, closes the KI-003 note)

Least-privilege roles (migration 0025 + `backend/scripts/bootstrap_db_roles.py`, wired into
`make migrate` stage 1 — idempotent, safe to re-run):

- `cti_api` — DML only on app tables/sequences; **no DDL/TRUNCATE/DROP** (api container).
- `cti_worker` — the same DML surface as cti_api; **no schema CREATE, no DROP/TRUNCATE/ALTER**
  (worker container; QA-15 F-03-02 revoked the legacy schema-CREATE grant as empirically
  unnecessary — partition maintenance runs entirely through the DEFINER function below). The partition-maintenance cron's `ensure_future_partitions` is **SECURITY
  DEFINER owned by cti_migrate** (0025 repair — `CREATE TABLE ... PARTITION OF` requires the
  parent's owner; the worker's cron would fail the moment a partition is actually missing),
  EXECUTE granted to worker+migrate only.
- `cti_migrate` — owns alembic DDL. `make migrate` = owner-side bootstrap (stage 1) + one-shot
  `migrate` compose service running alembic as cti_migrate (stage 2; profile-gated, `--build`
  per the P7-04 stale-image lesson). **Migrations never run in the api container.**
- No role has SUPERUSER/CREATEDB/CREATEROLE/REPLICATION (pinned by tests). Backup drills
  create/drop scratch DBs → they run under the **owner** credential in a maintenance context —
  deliberate trade-off (ADR-028 d6; sidecar PGUSER unchanged from P8-08).

### New required .env vars (compose fails by name if missing)

| Var | Purpose |
|---|---|
| CTI_API_DB_PASSWORD | cti_api role password (`openssl rand -hex 32`, URL-safe) |
| CTI_WORKER_DB_PASSWORD | cti_worker role password |
| CTI_MIGRATE_DB_PASSWORD | cti_migrate role password |

Rotation: manual `ALTER ROLE … PASSWORD` + .env update + `docker compose up -d api worker`
(the bootstrap never re-sets existing passwords — by design).

### Secrets hygiene

- Host `.env` must be **0600**, operator-owned (`chmod 600 .env`).
- Production secrets are environment-only injection (ADR-028 decision 7): no secrets manager
  for MVP; gitleaks + committed-secrets scan gate the repo side.
- CI uses synthetic role passwords in the workflow env ("synthetic by design, CI-only, never
  reused" — the established precedent).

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

### Scheduled backups (KI-020, P7-05; automated drill P8-08)

Capture **and restore verification** are automated via an opt-in sidecar — it does **not** join the default stack:

```bash
docker compose --profile backups up -d   # starts immediately-dumping loop (daily by default)
BACKUP_INTERVAL_SECONDS=3600 BACKUP_KEEP_COUNT=48 docker compose --profile backups up -d
docker compose exec backups ls -l /dumps  # dumps + .sha256 sidecars + last-drill-status.json
```

The sidecar runs `pg_dump` inside the same pinned postgres image (version match), stages each
dump to an mktemp-unique file then `mv`s atomically — filenames carry a per-capture random
suffix, so same-second captures can never overwrite each other (QA-13 F-07) — writes a standard
`<dump>.sha256` sidecar, and prunes by count (`BACKUP_KEEP_COUNT`, default 14 — each sidecar is
deleted together with its dump, and orphan sidecars whose dump is gone are reaped, QA-13 F-06).

**Every capture is followed by an automatic restore drill** (`scripts/verify-backup.sh`, same
container, same pinned client/server versions):

1. **Checksum first** — recompute the dump's sha256 and compare against the sidecar written at
   capture time. A truncated or tampered dump fails here, before any database is touched.
2. **Identity guard** — the drill may only touch databases it created itself. Right after
   `CREATE DATABASE`, the scratch gets a marker table (`p808_verify_marker`); before any
   `DROP`, the target must be absent or marked. A scratch name pointing at a pre-existing
   database — the source DB, production, anything — is refused loudly (exit 1, never touched,
   on any code path including the EXIT trap); marked leftovers from a crashed run are reaped
   (QA-13 F-02/F-09). **`VERIFY_SCRATCH_DB` must name a dedicated scratch database; the drill
   refuses any database it did not create.**
3. **Restore** — the dump is restored into the freshly created, marked scratch database, which
   is dropped afterwards whatever the outcome.
4. **Platform proof** — the restored database must contain `alembic_version` **and** a core table
   (`threat_actor`) in `information_schema.tables`: a dump of the wrong or an empty database
   restores cleanly, so checksum + restore alone cannot tell. Only a proven-restorable platform
   database counts as verified.

Every iteration writes `/dumps/last-drill-status.json` —
`{"ok": true|false, "ts": "<UTC ISO-8601>", "detail": "<human summary>"}` — on success **and**
on failed capture, failed drill, or even a failed status write. Capture failures, drill
failures and status-write failures (e.g. full or read-only `/dumps`) are all *recorded and
survivable*: the loop keeps looping and warns loudly when it cannot record (an unverified dump
still beats no dump). **Honest residual** (QA-13 F-08): the loop can still die on an unexpected
signal or a container-level failure — `restart: unless-stopped` brings it back, and the
monitoring hook below alerts on a missing/stale status file, which is how a dead loop is
noticed. The status `detail` is restricted to printable ASCII so the file always parses as
JSON regardless of `PGDATABASE` contents (QA-13 F-04).

Env knobs (all optional; defaults wired in `docker-compose.yml`):

| variable | default | meaning |
|---|---|---|
| `BACKUP_INTERVAL_SECONDS` | `86400` | sleep between capture iterations |
| `BACKUP_KEEP_COUNT` | `14` | dumps kept; `.sha256` sidecars are pruned with their dump. Must be a positive integer — an invalid value (non-numeric or < 1) disables pruning for the run with a loud warning; a misconfigured keep count never deletes dumps (QA-13 F-03). Pruning also never runs on a failed-capture iteration |
| `VERIFY_SCRATCH_DB` | `threatactors_verify_scratch` | scratch DB the drill restores into (dropped after). **Must name a dedicated scratch database** — the drill marker-checks and refuses any pre-existing database it did not create (QA-13 F-02) |
| `RUN_ONCE` | unset | `1` = exactly one capture+drill iteration then exit — testing only; never set it on the resident sidecar |

**Monitoring hook** — alert unless the newest drill is `ok` AND fresh (example for host cron or
any monitor that can run a shell; `ts` older than 2× the dump interval = stale). Uses a one-off
`run` container so it works whether or not the sidecar is resident (sidecar down ⇒ no status
file ⇒ alert):

```bash
docker compose run --rm --no-deps backups sh -c '
  s=$(cat /dumps/last-drill-status.json 2>/dev/null) || { echo "ALERT: no last-drill-status.json — sidecar down or never ran"; exit 1; }
  printf %s "$s" | grep -q "\"ok\": true" || { echo "ALERT: last drill not ok — $s"; exit 1; }
  ts=$(printf %s "$s" | sed -n "s/.*\"ts\": \"\([^\"]*\)\".*/\1/p")
  cutoff=$(date -u -d "@$(( $(date +%s) - 172800 ))" +%Y-%m-%dT%H:%M:%SZ)   # 48h — tune to 2× your interval
  if [ "$ts" \< "$cutoff" ]; then echo "ALERT: last drill stale (ts=$ts before $cutoff)"; exit 1; fi
  echo "backup drill OK (ts=$ts)"
'
```

Verified live 2026-12-14 (P8-08 post-remediation) on the dev stack — a `RUN_ONCE=1` pass
against the live dev database, then a standalone drill against a 200-byte-truncated copy of the
dump (sidecar copied alongside, so the mismatch is detected at the gate):

```text
backup: wrote /dumps/threatactors-20261214T170831Z-AkpnIl.dump (522633 bytes)
backup: checksum 84e1082b1ef9467c7c037107cd41f58c2a118f0bb4b5aff27e8790aac7276cf3
verify-backup: checksum OK (84e1082b1ef9467c7c037107cd41f58c2a118f0bb4b5aff27e8790aac7276cf3)
verify-backup: OK (p808_runbook_demo restored from /dumps/threatactors-20261214T170831Z-AkpnIl.dump, platform proof passed)
verify-backup: FAILED — checksum mismatch for /dumps/threatactors-20261214T170831Z-AkpnIl.dump.corruptdemo — expected 84e1082b…76cf3, recomputed 2e3508b2…7749 (dump truncated or tampered?)
```

(The `-AkpnIl` suffix is the F-07 mktemp uniqueness component — same-second captures can no
longer overwrite each other.) The success path exited 0 with `/dumps/last-drill-status.json`
recording `ok=true`; the truncated copy was refused at the checksum gate — exit 1, pinned by
`test_corrupt_dump_fails_drill` (mutation-verified: the hardened test fails against a
gate-neutered script). The monitoring hook above was exercised both ways: fresh `ok=true` status
→ `backup drill OK`, missing status file → `ALERT … sidecar down or never ran` (exit 1).

**Honest residual scope:** off-host copies are automated since P9-04 (off-host profile — see
below), but they are OPT-IN: without that profile running, dumps still live on a same-host volume
only — a disk loss takes source and dumps together. Alerting remains a manual-check posture
(ADR-028 decision 4): nothing pages anyone when a capture, drill, or replication fails — the
status files record it and the monitoring hook above is how you turn that into a page.
Do not run two sidecars concurrently against the same `VERIFY_SCRATCH_DB` — their drills would
disrupt each other's scratch database (fails loudly; scratch-only, never live data). The sidecar
drill proves *restorability*; deeper content verification (per-table row counts +
md5 over ordered full-row text) stays available on demand via `scripts/backup-drill.sh`. The full
sidecar contract is pinned by `backend/tests/test_backup_sidecar.py` (real scripts, real sidecar
container: success path, corrupt-dump refusal at the checksum gate, wrong-database refusal,
scratch identity-guard refusals, prune pairing + orphan reaping, KEEP-count validation,
capture/drill failure markers, JSON-parseable status file, KI-021 leading-zero keep-count
rejection).

### RPO note — honest current state

**Capture, per-capture restore verification, and off-host replication are automated (P7-05
capture, P8-08 drill, P9-04 off-host); ALERTING is not (ADR-028 decision 4 — manual-check
posture at launch).** With the `backups` profile running, every kept dump is checksum-verified
and restored into a scratch database at capture time. With the `offhost` profile ALSO running,
verified dumps are replicated (restic, encrypted) to S3-compatible storage on
`BACKUP_OFFHOST_INTERVAL_SECONDS` (default daily). **Honest RPO:** local dumps ≤ one dump
interval; the OFF-HOST copy is the newest *replicated verified* dump, so off-host RPO ≤ dump
interval + replication interval — worst case ~48h with both at daily defaults, typically ~24h
when aligned. ADR-028's "≤24h" is the dump-stage bound; to guarantee ≤24h OFF-HOST, tighten
`BACKUP_OFFHOST_INTERVAL_SECONDS` (e.g. 3600 → replication lag ≤1h; cost: storage/network/CPU).
Without the profiles, backups are manual-trigger only. Incident planning must assume: nothing
pages anyone when a capture, drill, or replication fails — `last-drill-status.json` and
`last-copy-status.json` record it, and the monitoring hook above is how you turn that into a
page (check both files; see the off-host section for the copy-status semantics). Operators
should still:

1. Run `scripts/backup-drill.sh <prod-db> KEEP_DUMP=1` (row-level content verification) before
   any schema migration or deploy — the sidecar drill proves restorability, not data fidelity;
2. Treat kept dumps and `/dumps` as sensitive material (full intelligence data, TLP applies);
3. Keep the off-host profile running in production (it is the disaster-recovery leg) and check
   `last-copy-status.json` freshness alongside the drill status — a stale copy status means the
   off-host leg is down even while local dumps keep succeeding.

### Off-host replication (P9-04 — closes the KI-020 residual; folds KI-021)

Encrypted, versioned restic copies of VERIFIED dumps to S3-compatible storage. The replicator
copies only dumps carrying the `.verified` marker whose checksum STILL matches at copy time —
a failed-verify dump is never replicated and never reported good ("never claim a good copy that
doesn't exist", pinned by test).

**Start (opt-in profile — plain `up` never starts it):**
    docker compose --profile backups --profile offhost up -d

**New .env vars:** `RESTIC_PASSWORD` (REQUIRED — fail-by-name at compose interpolation AND at
script runtime; encrypts the restic repo: **KEY LOSS = REPO LOSS**; set a REAL secret before
enabling offhost — the `.env.example` placeholder `change-me-…` is NOT a secret),
`RESTIC_REPOSITORY` (e.g. `s3:http://seaweedfs:8333/<bucket>` for the test target, or your
production S3 URL), `OFFHOST_S3_ACCESS_KEY`/`OFFHOST_S3_SECRET_KEY` (path-style:
`OFFHOST_S3_FORCE_PATH_STYLE=true` for SeaweedFS/MinIO-class endpoints),
`BACKUP_OFFHOST_KEEP=7`, `BACKUP_OFFHOST_INTERVAL_SECONDS=86400`, `OFFHOST_PRUNE=0`
(forget runs with the validated keep count, never <1; prune is opt-in — the heavier operation).

**Monitor:** `/dumps/last-copy-status.json` `{ok, ts, detail}` — sibling of the drill status
file (P8-08 semantics untouched). `ok=true` strictly means a real restic backup succeeded;
alert unless ok AND fresh. Copy-pasteable hook (mirrors the drill hook above — wire BOTH to
whatever scheduling you run; F-04-02):

```bash
s=$(docker volume inspect threatactors_backup-dumps --format '{{.Mountpoint}}' 2>/dev/null \
      | xargs -I{} cat {}/last-copy-status.json 2>/dev/null) \
  || { echo "ALERT: no off-host copy status — offhost profile down or never ran"; exit 1; }
printf %s "$s" | grep -q '"ok": true' || { echo "ALERT: last off-host copy NOT ok — $s"; exit 1; }
ts=$(printf %s "$s" | sed -n "s/.*\"ts\": \"\([^\"]*\)\".*/\1/p")
cutoff=$(date -u -d "@$(( $(date +%s) - 172800 ))" +%Y-%m-%dT%H:%M:%SZ)   # 48h — tune to 2× your interval
if [ "$ts" \< "$cutoff" ]; then echo "ALERT: last off-host copy stale (ts=$ts)"; exit 1; fi
echo "off-host copy OK (ts=$ts)"
```

**Stale-lock recovery (F-04-03):** a killed mid-backup run can leave a restic lock in the
repository; the replicator then reports ok=false with a lock error in `detail` (the last good
copy stays intact — the failure mode is safe). Recovery:
`docker compose --profile offhost run --rm offhost restic unlock` (uses the repo env from the
service), then let the next interval retry (or run the replicator manually). Never delete the
repo or re-init to "fix" a lock — that orphans snapshots.

**Restore-from-S3 procedure (the acceptance proof, pinned by
`test_restore_from_s3_produces_a_restorable_platform_database`):**
`restic restore latest --target <dir>` → `pg_restore` into a fresh DB under the owner
credential → verify platform proof (alembic_version + seeded content survives verbatim).

**Rotation:** `restic key migrate` — never a silent re-init (the old repo's snapshots would be
orphaned; key loss = repo loss).

**Test target = SeaweedFS (P9-04 deviation, evidence-backed):** the brief named MinIO, but
`minio/minio` is no longer anonymously pullable (Docker Hub repo deleted; quay.io 401 — verified
2026-12-16 via `docker manifest inspect`, exit 1) and the project is archived/unmaintained.
SeaweedFS (`chrislusf/seaweedfs:4.58`, digest-pinned, profile-gated, tmpfs-backed) is the test
S3-API target — actively maintained, restic listed as a supported client. Production S3
(Backblaze B2 / AWS S3 / Wasabi / self-hosted MinIO) = endpoint + credentials config swap; no
code change. **CI:** the off-host suite uses the KI-026 skip pattern (skips remotely under
service containers; runs in every local `make ci` integration tier).

### Failure modes worth recognising

| symptom | meaning |
|---|---|
| `cannot list tables in X` | wrong database name / stack down |
| `pg_restore into T failed` | dump corrupt or version skew — do not trust prior dumps, re-dump |
| `integrity mismatch — table\|rows\|checksum diffs` | the diff names the exact tables; treat restore as unverified until clean |
| `comparison collapsed` | guard fired: compare query returned fewer rows than tables — script bug or catalog anomaly, never a data verdict |

## TLS edge / reverse proxy (P9-02 — ADR-028 decision 1)

Production topology: single host; Caddy is the ONLY public surface (host 80/443);
api/postgres/redis stay 127.0.0.1-host-bound / compose-internal.

### Start / verify / stop
    docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait   # or: make prod-up
    scripts/proxy-smoke.sh     # or: make proxy-smoke — 21 assertions: redirect, TLS+headers, ports, KI-007 keying
    docker compose -f docker-compose.yml -f docker-compose.prod.yml down   # or: make prod-down — NEVER -v on prod

### Deploy-time inputs (.env on the prod host, 0600)
- PROXY_SITE_ADDRESS=<domain> — DNS must point here BEFORE first up (Let's Encrypt automation).
- CORS_ORIGINS=["https://<domain>"] — explicit only (wildcards rejected, ADR-009).
- TRUSTED_PROXY_HOPS=1 — exactly the hops you own; raising blindly = rate-limit bypass (KI-007).
- PROXY_HTTP_PORT/PROXY_HTTPS_PORT — override 80/443 only if occupied.
- Base secrets unchanged from the base stack.

### Ops notes
- Cert/ACME state in named volumes caddy-data/caddy-config; plain `down` keeps them,
  `down -v` forces re-issuance (ACME rate limits apply to real domains).
- HSTS max-age=31536000; includeSubDomains at the edge (no preload — one-way commitment).
- App security headers pass through Caddy untouched — proxy-smoke asserts survival.
- api's 127.0.0.1:8000 binding remains for host-local debugging; NOT the public path
  (public path: proxy → compose network → api:8000).
- Caddy admin API is container-internal only (localhost:2019 inside the proxy container;
  healthcheck target, never published). Logs: `docker compose ... logs proxy`.
- Known trade-off (recorded for hardening): the upstream Caddy image runs as root
  (no non-root user, /data root-owned); single-purpose and Docker-sandboxed.

## Daily check & monitoring (P9-05 — ops-status.sh)

Run `scripts/ops-status.sh` from the repo root (host with docker + .env per .env.example;
or `make ops-status`). Each line is `<signal> <PASS|WARN|FAIL> <detail>`; exit 0 = no FAIL.
Seven signals: drill-status, copy-status, disk-headroom, cert-expiry, worker-heartbeat,
healthz, ingest-status. Interpretation: `drill-status`/`copy-status` WARN = the opt-in backup
profiles aren't running — healthy-by-posture on a dev stack, but on a host where a profile IS
expected, investigate (`docker compose --profile backups ps`, `docker compose logs backups`);
FAIL = last run not ok, or stale beyond `OPS_FRESHNESS_SECONDS` (default 48h = 2× the daily
interval — the same window as the monitoring hooks above; tune both sides via the shared knob).
`disk-headroom` FAIL = the filesystem backing docker's data is below `OPS_DISK_MIN_FREE_PCT`
(default 10) free — prune images/volumes before the sidecar's dumps fail to write.
`cert-expiry` WARN = no prod edge running (dev); FAIL = the edge cert expires within
`OPS_CERT_MIN_DAYS` (default 14). `worker-heartbeat` FAIL = `arq:queue:health-check`
absent/expired — the worker is dead. `healthz` FAIL = api down or a dependency is down
(readyz 503). `ingest-status` — see the daily-ingest subsection below. The two RUNBOOK hooks
above remain the cron-wired alert path (ADR-028 d4); this script ties them together for the
manual daily check and the P9-08 rehearsal.

### Daily ingest check (P9-07)

Ingestion is automated: worker arq crons (ADR-028 d5) — **daily 04:00 UTC default**: KEV +
advisories + NVD + EPSS (+ MISP when configured, + TAXII when enabled); **weekly Monday
04:30 UTC** (module constant): ATT&CK pinned re-ingest (version bumps stay manual, ADR-015).
Each firing records a collection_run (`trigger='scheduled'` → RunsPage) and writes
`/ingest-status/last-ingest-status.json`. ops-status `ingest-status`: PASS fresh-ok ·
WARN absent (opt-in / `INGEST_ENABLED=false`) · FAIL not-ok or stale beyond
`OPS_FRESHNESS_SECONDS` (48h = 2× daily — dead-cron semantics, like drill/copy). On FAIL:
`docker compose logs worker | grep worker.ingest`; per-run detail via collection_run (the same
rows RunsPage shows); the status file via `docker compose run --rm --no-deps worker sh -c 'cat
/ingest-status/last-ingest-status.json'`; re-run any connector manually from RunsPage —
idempotent.

Knobs (.env, all documented in .env.example): `INGEST_ENABLED` (default true — set false on
test/staging), `INGEST_HOUR`/`INGEST_MINUTE` (daily cron, UTC; the weekly ATT&CK cron is a
module constant), `INGEST_STATUS_DIR` (default /ingest-status), `OPS_INGEST_VOLUME`
(host-side read path), `INGEST_TAXII_ENABLED` (default **false** — zero TAXII calls when off;
the client is never constructed), `TAXII_URL`/`TAXII_COLLECTION`, `MISP_URL`/`MISP_API_KEY`
(the MISP leg runs only when both are set).

Worker-slot budget: the scheduled-ingestion cron job occupies ONE worker slot for its whole
lifetime (the firing waits for the enqueued collection runs to drain before returning). Keep
the worker's `max_jobs` ≥ 2 (pinned/default: 10) — at max_jobs=1 or 2 the waiting firing
starves the very `run_collection` jobs it waits for and every firing ends in TIMEOUT.
`WorkerSettings.max_jobs` is pinned explicitly so the assumption is changeable deliberately.

Weekly-leg cross-check (KI-029): the weekly ATT&CK leg shares the same ingest-status signal
as the daily leg (last-writer-wins) — a dead weekly-only cron is INVISIBLE on ops-status (the
daily firing keeps the file fresh). If the weekly re-ingest matters — e.g. after an ATT&CK
version-pin bump (ADR-015) — cross-check RunsPage for a recent `mitre_attack` row with
trigger='scheduled' (expected Monday 04:30 UTC); absence beyond the window means the weekly
leg is dead.

## Backup-status endpoint (P9-05 — feeds the P9-05b widget)

`GET /api/v1/ops/backup-status` — admin-only (401 unauth, 403 analyst/reader; denials audited
by the shared role dependency; the GET itself is not audited — platform convention: audit-log
covers state-changing actions). Returns `{drill: {state, ts, detail}, copy: {state, ts, detail},
generated_at}` where state ∈ `ok | failed | stale | not-running`; `not-running` (200, never a
500) = the status file is absent (profile opt-in). Both legs are independent: a `stale`/`failed`
**copy** leg while drill stays `ok` is the sole signal that the off-host leg died (the PM's hard
requirement — both files surfaced). Freshness window = `OPS_FRESHNESS_SECONDS` (default 172800
= 48h), shared with `scripts/ops-status.sh`. The api container mounts the `backup-dumps` volume
read-only at `/dumps`.

## Backup-status widget (P9-05b)

Admins see a **Backup Status** card on the dashboard (`/`): the Drill (`last-drill-status.json`)
and Off-host copy (`last-copy-status.json`) legs are always surfaced as independent rows — a
`stale`/`failed` **copy** leg while drill stays `ok` is the dashboard-side signal that the
off-host leg died (the P9-05 endpoint's hard requirement: both files, both legs). State colours
follow the platform severity tokens with the state word always shown: `ok` green · `failed` red ·
`stale` amber · `not-running` grey/neutral (opt-in profile absent — healthy-by-posture on a dev
stack, never an error). Producer `detail` is shown verbatim. Refresh: 60s poll + refetch on
window focus (daily cadence, 48h window). Admin-only: hidden and never fetched for non-admins
(the endpoint 403s anyway). The widget is in the server catalogue (migration 0026 seeds
`backup-status`) and renders as a standard grid tile; a pinned-card stopgap existed until that
seed landed and steps aside automatically. Catalogue role-visibility residual: KI-028.

## User provisioning & access management (P9-06 — production path)

The platform has no public registration. Provision accounts with the management CLI against
the production database:

```
ENVIRONMENT=production DATABASE_URL=postgresql+asyncpg://… python -m app.cli create-user \
  --email <email> --role <admin|analyst|reader> [--clearance <CLEAR|GREEN|AMBER|RED>]
```

Password is **never** a CLI argument (process-listing leak). Either set
`CTI_CREATE_USER_PASSWORD` for scripted provisioning, or run interactively (TTY) for a hidden
getpass prompt with confirmation. Minimum 8 characters (login parity). Clearance defaults to
`CLEAR` (least privilege); the TLP vocabulary is `CLEAR/GREEN/AMBER/RED`. Exit codes:
0 created · 2 invalid input (nothing written) · 3 user already exists (no overwrite) ·
4 created but audit failed (investigate immediately). Every creation is audited
(`action='user.created'`; operator recorded as `details.actor='cli:<os-user>'`,
`actor_user_id` NULL by design — the audit actor column is a user FK). The dev seeder
`seed-users` refuses `ENVIRONMENT=production` (demo credentials); it is not part of the
production path. After creating an account, verify login, then issue connector API tokens
per the section below.

### Connector API-token issuance (admin only)

1. Log in as admin (`POST /api/v1/auth/login` with cookie session) — the session sets
   `access_token`, `refresh_token` and a readable `csrf_token` cookie.
2. `POST /api/v1/api-tokens` with JSON `{"name": "<connector-name>", "scopes": ["<scope>", …]}`
   (name 1–120 chars; ≤50 scopes), sending the `X-CSRF-Token` header equal to the `csrf_token`
   cookie value. Requires role **admin** (403 otherwise) and the CSRF header on state-changing calls.
3. Response `201`: `{"id", "name", "scopes", "token"}` — the `token` (`cti_…`) is the plaintext,
   shown **exactly once**; only its sha256 hash is stored. Capture it immediately into the
   connector's secret store; it cannot be recovered later.
4. Audit: issuance records `api_token.created` (actor = issuing admin);
   `GET /api/v1/api-tokens` lists active tokens (metadata only — never hashes);
   `DELETE /api/v1/api-tokens/{id}` soft-revokes (204, audited `api_token.revoked`).
5. Note: scopes are currently free-form labels; bearer authentication resolves to the issuing
   user's role/clearance (no per-scope enforcement yet — follow-up candidate).
6. Rotation: issue a new token, update the connector, revoke the old one.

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
| No recent dumps despite `backups` profile, or `last-drill-status.json` shows `ok=false` | Sidecar not running (`docker compose --profile backups ps`) or capture/drill failed — check `docker compose logs backups` and the status `detail`; run `scripts/backup-drill.sh` manually meanwhile | KI-020 mitigated; per-capture drill automated P8-08 (alerting still operator-wired — see monitoring hook) |
| Session cookie captured / token replay window | Access tokens are short-lived but there is a bounded rebinding window for stolen cookies; ports bind 127.0.0.1 only, so exploitation needs local access | KI-019 accepted risk (P7-05 triage) |
| Audit/collection_run rows piling into `*_default` partition after 2027-12 | Automated since P8-01: worker cron calls `ensure_future_partitions(3)` daily (03:15 UTC). Manual catch-up if the worker was down for months: `SELECT ensure_future_partitions(N);`. Inserts NEVER failed — DEFAULT partitions absorb them; check with `SELECT count(*) FROM audit_log_default` growth | KI-005 closed P8-01 |
| Refresh rate limiting wrong when behind a proxy (all clients share one bucket, or spoofed XFF minting buckets) | Set `TRUSTED_PROXY_HOPS=N` where N = exactly the proxy hops you own (1 for a single nginx). Default 0 ignores XFF entirely. Garbage in the chain falls back to socket IP — never a bypass. Wrong N = rate-limit bypass; see .env.example warning | KI-007 closed P8-04 |
| `duplicate key value violates unique constraint` on ingest retry | Connector idempotency keys working as intended — inspect the `collection_run`, do not delete constraints | by design |
| Trigger returns 202 but run never progresses past `queued` (or a source is stuck "already queued or running") | No worker consuming the queue (`docker compose ps worker`, `logs worker`) — start it; for a stale `running` row from a killed worker, reconcile with the UPDATE shown in Connector configuration | KI-016 closed P8-07 |
| Redis "database index out of range" in tests | Test suites use per-module DB indexes; compose redis runs `--databases 32` — keep that flag if recreating | fixed P5-04 |
