# Threat Actor Analysis Platform

A Cyber Threat Intelligence (CTI) platform for investigating, correlating, assessing and
monitoring threat actors using established analytical methodologies: MITRE ATT&CK, Diamond
Model, Cyber Kill Chain, Analysis of Competing Hypotheses and the intelligence cycle.

**Status (2026-12-17): Phase 9 — production go-live prep, in progress.** Phases 0–8 are
delivered and accepted (see `docs/ROADMAP.md`); of the Phase 9 tasks, six are accepted
(target architecture, TLS edge, least-privilege DB roles, off-host backups, ops dashboard +
backup-status widget, provisioning CLI), daily scheduled ingestion is in QA, and the
production rehearsal + go/no-go is queued. Live task state: `docs/TASKS.md`.

## Stack

React + TypeScript + Vite · FastAPI + SQLAlchemy + Alembic · PostgreSQL (JSONB, FTS) ·
Redis + arq workers · Docker Compose (digest-pinned images) · Caddy TLS edge (production
overlay) · restic off-host backups (S3-compatible). Python 3.13 (ADR-010).

## What it does

- **Auth & access** — session auth, three roles (admin/analyst/reader) enforced server-side
  on every endpoint, audit-logged state changes, generated role×endpoint authz matrix as a
  blocking gate.
- **Threat actor management** — actors, aliases with provenance, external IDs,
  classification/motivations, targeting, campaigns.
- **Intelligence ingestion** — registry connectors (MISP, TAXII/STIX, CISA KEV, CISA
  advisories, NVD, EPSS, ATT&CK) with manual triggers **and scheduled arq crons** (daily
  feeds + weekly pinned ATT&CK re-ingest with technique-delta detection; ADR-028 d5).
- **Analytical engine** — Diamond Model, kill-chain, ACH support, evidence-backed
  technique/campaign correlation (observed vs inferred kept distinct).
- **Visualisation** — widget-registry dashboard, graph explorer, ATT&CK matrix, timeline,
  targeting map, vulnerability overview (ECharts/React Flow/MapLibre).
- **Reporting** — docx/pdf export on a shared block model with TLP export boundaries.
- **Operations** — one-command `ops-status` summary, automated backup drills + encrypted
  off-host replication with proven restore-from-S3, admin backup-status widget, user
  provisioning CLI, least-privilege database roles (ADR-028 d6).

## Key documents

| File | Purpose |
|---|---|
| `AGENTS.md` | Project-wide agent instructions and execution policy |
| `docs/ROADMAP.md` | Phased delivery plan + status |
| `docs/TASKS.md` | Task register (live status + history) |
| `docs/ARCHITECTURE.md` | System architecture (+ Phase 8/9 addendum) |
| `docs/DECISIONS.md` | Architecture decision records (ADR-001…028) |
| `docs/RUNBOOK.md` | Operations: start/stop, migrations, backups, TLS edge, ops checks |
| `docs/DEVELOPMENT_STANDARDS.md` | TDD, style, API and review standards |
| `docs/TEST_STRATEGY.md` | Test layers, gates, coverage floors |
| `docs/KNOWN_ISSUES.md` | KI register (dispositioned, with residuals) |
| `docs/TEST_RESULTS.md` | Test evidence per delivery |
| `docs/HANDOVER.md` | Phase handover notes |
| `docs/reviews/` | Independent QA/security review records |

## Quick start (development)

```bash
cp .env.example .env      # then set real secrets: openssl rand -hex 32 for every
                          # JWT_SECRET, POSTGRES_PASSWORD, REDIS_PASSWORD,
                          # CTI_API_DB_PASSWORD, CTI_WORKER_DB_PASSWORD,
                          # CTI_MIGRATE_DB_PASSWORD, RESTIC_PASSWORD (compose fails
                          # by name if any is missing — P1-01 contract)
make api worker           # build + start postgres, redis, API (:8000), arq worker
make migrate              # two-stage: owner-side role bootstrap, then alembic as cti_migrate
make seed-demo            # fictional demo users/actors/campaigns (random password, printed once)
make frontend             # Vite dev server (:5173) — separate process

./scripts/compose-smoke.sh   # healthchecks + /readyz + queue round-trip verification
./scripts/ops-status.sh      # one-command ops summary (or `make ops-status`)
```

All host ports bind to 127.0.0.1 only. Demo logins: `demo-admin@acme.example` (admin),
`demo-analyst@…`, `demo-reader@…` — the seeder prints the run-time password once; nothing is
committed (KI-010). The seeder refuses `ENVIRONMENT=production`.

## Tests & gates

```bash
make test-unit          # backend unit tier — no services required
make test               # unit + integration (integration needs the ephemeral test stack)
make ci                 # EVERY gate in blocking order — the single source of gate truth
                        # (lint → typecheck → unit → worker-smoke → alembic-fresh →
                        #  integration → authz-matrix → security scans → coverage-gate)
```

The ephemeral test stack (ports 15432/16379, tmpfs data) is managed by the Makefile targets;
`make ci-down` tears it down. Coverage floors and the full gate list live in
`docs/TEST_STRATEGY.md`; evidence lives in `docs/TEST_RESULTS.md`.

## Production

```bash
# deploy-time inputs: .env on the prod host, chmod 600 (RUNBOOK "TLS edge" + "Database roles")
make prod-up            # base stack + Caddy TLS edge overlay (443/80; ACME state in volumes)
make proxy-smoke        # verify the edge: redirect, TLS+headers, public-ports-only, rate-limit keying
```

Optional opt-in profiles (never started by plain `up`):

```bash
docker compose --profile backups --profile offhost up -d   # scheduled backup drills +
                                                           # encrypted off-host replication
                                                           # (RESTIC_PASSWORD; restore-from-S3
                                                           #  proven — see RUNBOOK)
```

Full operational detail — migrations, roles, backups, drills, restores, TLS edge, ops checks,
incident triage — is in `docs/RUNBOOK.md`, which records what was actually executed, not what
is theoretically possible.

## Clean-clone verification

`scripts/clean-clone-test.sh` clones the repo into a temp dir, generates `.env` from
`.env.example`, brings the stack up and verifies it end-to-end — the contract that a fresh
clone works with no host state (P7-04; it caught the migration-assets gap that silently broke
`make migrate` for four phases).
