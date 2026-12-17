# Architecture

Status: **v1.0 Accepted** (2026-11-30) — consolidated from reviews 01–06 (`docs/reviews/`).
Review findings are folded in below; each major change cites its source review.
**Addendum (2026-12-17): §10 records the Phase 8/9 architecture changes** (execution model,
TLS edge, DB roles, backup chain, ops surface, provisioning) per ADR-027/ADR-028 — sections
1–9 remain the Phase 0–7 baseline, unchanged except where §10 supersedes them.

## 1. Goals & priorities

Analytical correctness → evidence/provenance → data integrity → security → testability →
maintainability → UX → performance. Must remain useful with only public, key-free sources.

## 2. System overview

```text
React SPA (Vite/TS/Tailwind; TanStack Query · Zustand · ECharts · React Flow)
   │ REST /api/v1 + WebSocket /ws
FastAPI: auth/RBAC+clearance · actor/campaign/assessment APIs · graph & search · reports · audit
   │ SQLAlchemy(async)+Alembic          ▲ arq jobs (Redis queue)
PostgreSQL 16: JSONB, FTS(tsvector+pg_trgm), partitioned run/audit tables
   ◄── connectors: MITRE STIX · CISA KEV/advisories · NVD · EPSS · MISP · TAXII · RSS
```

## 3. Backend structure (`backend/app/`)

`api/v1/*` routers · `services/` business logic · `models/` ORM · `schemas/` Pydantic contracts ·
`connectors/` (base.py + per-source) · `correlation/` rules · `workers/` arq tasks ·
**`core/`**: domain errors + central handler, DB session/Base/provenance mixin, error-code registry,
cursor-pagination helper, config. [R3]

Connector contract adds: per-source advisory lock during upsert + `ON CONFLICT` discipline; sync
watermark persisted; SSRF allow-list, timeout, response-size and decompression caps declared in the
ABC itself (enforced centrally, not per connector). [R3][R6-QA4]

## 4. Data model — authoritative additions over v0.1

**Controlled confidence vocabularies** (one enum per context; never blended) [R1-J3]:
`TierConfidence = confirmed|assessed|suspected` (relationship link strength) ·
`AttributionLevel = identified|assessed|suspected|unknown` · `IcConfidence` 6-level IC scale
(assessment judgements) · `MotivationStatus = confirmed|assessed|unknown`.

- **Source** entity: publisher, type, `reliability` (Admiralty A–F), upstream-source FK/lineage so
  republications count as ONE independent line. Evidence gains `reliability`, `upstream_source_id`,
  `observation_time` (event time ≠ collection time; recency queries use it). [R1-C2][R5]
- **Relationship**: typed edges with `edge_type` FK into a **versioned edge-type registry** (type,
  directionality, allowed entity pairs, transitivity policy default non-transitive, rule tier ceiling);
  `review_state = pending|accepted|rejected|suppressed` + reviewer/reviewed_at; schema CHECK: rows with
  `created_by=rule:*` capped at `suspected`; **suppression signature table** keyed (rule_id, src, dst)
  so dismissed edges are never re-minted. Third-party STIX/MISP relationship imports land as *claims*
  (asserting party recorded), tier ≤ suspected. [R2-C1..C5][R5]
- **Entity resolution**: per-type deterministic match keys only for auto-dedup within same source;
  cross-source candidates go to `entity_merge` approval table (evidence-backed, analyst-approved);
  merges set nullable `merged_into_id` tombstone — never DELETE, reversible by re-pointing links. [R1-C1][R5]
- **AttributionStatement**: first-class object — question, competing hypotheses + ACH matrix ref,
  evidence refs, alternatives considered, `AttributionLevel`, analyst, dates. Graph edges may point to it;
  attribution is never expressed solely as a relationship tier. [R1-C3]
- **ProtectedScope/PIR** entity: configured sectors/countries/orgs the org protects — target-relevance
  scoring measures against this; without it that dimension stays unimplementable. [R1-J4]
- **TechniqueMapping**: sub-technique granularity (`T1021.004`, parent mapping must NOT imply children),
  `tactic` + `matrix` (enterprise|mobile|ics) per row, technique *name snapshot* at mapping time,
  deprecation/replacement workflow flagging stale rows, inference basis (`analyst|source-asserted|rule-derived`)
  + author, first/last seen, incident-level mappings allowed. ATT&CK ingestion pinned to named version (v20 baseline). [R2-M1..M4]
- **DiamondInstance**: role-typed vertex links (`adversary|capability|infrastructure|victim`, many-per-role)
  into existing entities; meta-characteristics as columns (confidence, complexity, multi-stage, extension);
  activity-thread id + previous-instance link for phase transitions. [R2-M5]
- **KillChainStageObservation**: enumerated 7 stages + `observation_state = observed|absent|unassessable`
  (+ observability note; timestamps with uncertainty bounds) + defensive-intervention field. [R2-M6]
- **Assessment**: `supersedes_id` self-FK lineage, `assessor_type human|rule`, mandatory override reason,
  `weights_version` FK to weight-set registry — historical composites stay interpretable after reconfiguration. [R1][R5]
- Storage: JSONB only for raw payloads/metadata; GIN tsvector + pg_trgm (aliases); composite btree on
  relationship(src,dst) for CTEs; monthly partitioning of `collection_run`/`audit_log`; Evidence retained indefinitely. [R5]

## 5. Frontend (`frontend/`)

v0.1 plan stands plus: **URL state tier** (filters, focus node, date range, matrix selection router-serialised
for shareable triage links) + query-key taxonomy, staleTime policy and cross-resource invalidation map [R4];
graph contract must carry `truncated`, `limit`, per-node `degree_total` vs `degree_returned` — UI shows
"showing N of M relationships" + expand affordance, never silent truncation [R2-C4][R4]; observed/inferred and
confirmed/assessed/suspected use distinct tokenised channels (pattern/border/glyph), never one colour ramp [R4];
widgets via react-grid-layout with versioned server-side schema `{version, widgets:[{id,type,x,y,w,h,config}], filters}`
(saved config = query state, drag draft = Zustand; unknown types → placeholder) [R4]; **MapLibre deferred** —
MVP targeting map uses ECharts geo + bundled TopoJSON (no IP→geo egress) [R4]; chart binning/matrix-cell/
truncation logic in pure fixture-tested modules, thin components under Playwright smoke, MSW for API mocks, axe on graph/matrix routes [R4].

## 6. Auth & security architecture — decisions resolved per QA review

- **Auth mode (ADR-009):** browser sessions = httpOnly cookies (`SameSite=Strict`), access 15 min +
  refresh rotation with reuse detection; CSRF via custom-header requirement on state-changing calls.
  Programmatic API access = separate long-lived scoped bearer tokens. One mode per client type — no dual-mode ambiguity. [R6-QA1]
- **RBAC + clearance:** role×capability matrix (admin/analyst/reader) AND user `clearance_tlp`; every read/export
  filters by marking ≤ clearance; export boundary is the named enforcement point with a dedicated test suite. [R6-QA2/QA3]
- Audit covers auth events, denied authorisation attempts and mutations (service-level hooks, not middleware-only). [R6-QA3][R3]
- Connector SSRF posture as in §3 + negative fixtures proving private/link-local/metadata IPs refused. [R6-QA4]
- Rate limiting on Redis backend (multi-worker safe) for auth/search. [R3]

## 7. Deployment — unchanged from v0.1 (Compose: postgres, redis, api, worker; env config; healthz/readyz).

## 8. Testing architecture — Phase 1 gate additions [R6-QA5..QA7][R3]

`docs/TEST_STRATEGY.md` lands **before the first `[feat]` commit**. Blocking CI gates: ruff+mypy+bandit+pip-audit,
eslint+tsc+vitest, secrets scan, coverage floor (no regressions), generated **role×endpoint authz matrix suite**,
connector negative fixtures (SSRF refusal, malformed payloads, 429 retry), worker/job tests (idempotency, bounded
retry, partial failure), migration upgrade-on-fresh-DB + seeded-row test. API integration uses httpx AsyncClient with
lifespan (not sync TestClient) against real Postgres; Redis via test double for unit tier, real Redis in CI service.

## 9. Resolved open questions

Queue: **arq** on Redis (async-native, fits stack) [ADR-010] · Python pinned **3.13** backend (CI matrix later) [ADR-010]
· Graph queries: default depth 2 / hard max 4, `CYCLE` guard, statement timeout, truncation flag surfaced [R2-C4]
· ATT&CK pinned v20 at ingestion, re-validate on upgrade [R2].

## 10. Phase 8/9 architecture addendum (2026-12-17)

Supersedes §7's deployment baseline and extends the execution model; decisions recorded in
ADR-027 (independent pipeline) and ADR-028 (production go-live, seven decisions).

### 10.1 Execution model — queued + scheduled (ADR-027, P8-07; ADR-028 d5, P9-07)

Connector execution runs on the arq queue: manual triggers insert a `queued` collection_run
row (migration 0024) and enqueue `run_collection`, which the worker adopts through the
sanctioned runner (advisory-lock dedup). Scheduled work is arq cron on the same worker:
partition maintenance (P8-08) and daily ingestion (P9-07 — daily KEV/advisories/NVD/EPSS +
weekly pinned ATT&CK re-ingest with technique-delta detection; MISP/TAXII config-gated).
Crons enqueue the same `run_collection` path (trigger='scheduled'), so recording + RunsPage
surfacing are shared. Worker liveness is observable via the arq heartbeat key
(`arq:queue:health-check`, TTL = interval+1).

### 10.2 TLS edge (ADR-028 d1, P9-02)

Production overlay (`docker-compose.prod.yml`): Caddy (digest-pinned) terminating TLS on
443/80, ACME state in named volumes, HTTP→HTTPS redirect, security headers (HSTS),
rate-limiting preserved with trusted-proxy XFF keying (P8-06/KI-007: TRUSTED_PROXY_HOPS
exactly-N-you-own contract). Dev stack remains 127.0.0.1-only without the edge.

### 10.3 Least-privilege database roles (ADR-028 d6, P9-03 — closes the KI-003 note)

Three roles instead of the owner superuser: `cti_api` (DML only), `cti_worker` (DML, no
DROP), `cti_migrate` (DDL owner). `make migrate` is two-stage: owner-side role bootstrap
(`bootstrap_db_roles.py`, idempotent) then alembic **as cti_migrate** via a profile-gated
one-shot service — migrations never run in the api container. Partition maintenance uses a
SECURITY DEFINER function owned by cti_migrate (PARTITION OF requires parent ownership);
search_path pinned, EXECUTE narrowed. Passwords injected per-service (compose `:?`
fail-by-name); `.env` chmod 600.

### 10.4 Backup chain (ADR-028 d2–d3, P7-05/P8-08/P9-04 — closes the KI-020 off-host leg)

Capture (atomic nightly dumps + sha256 sidecars) → restore drill (checksum-first, scratch-DB
restore behind a marker identity guard, platform proof, `/dumps/last-drill-status.json`) →
`.verified` marker → **off-host replication**: encrypted versioned restic copies to
S3-compatible storage (test target SeaweedFS — MinIO no longer anonymously pullable; ADR-028
d3 amendment), copying only verified dumps whose checksum still matches ("never claim a good
copy that doesn't exist"), freshness at `/dumps/last-copy-status.json`. Restore-from-S3 is
the acceptance proof (proven end-to-end). Honest RPO: local ≤ dump interval; off-host ≤ dump
+ replication interval (worst ~48h at daily defaults). Alert wiring remains operator duty
(ADR-028 d4 manual-check posture).

### 10.5 Ops surface (ADR-028 d4, P9-05/05b/07)

`scripts/ops-status.sh` — seven-signal one-command summary (drill/copy/ingest status, disk
headroom, cert expiry, worker heartbeat, healthz/readyz); exit 0 = no FAIL, WARN never fails
(opt-in-absent = healthy-by-posture); freshness window shared (OPS_FRESHNESS_SECONDS, 48h
default). Admin-only `GET /api/v1/ops/backup-status` (both backup legs, states
ok|failed|stale|not-running, never-500) feeds the admin backup-status dashboard widget
(widget-registry pattern; catalogue-seeded via migration 0026; role-visibility residual
KI-028). Ingestion status: `/ingest-status/last-ingest-status.json` (P9-07) — dead-cron =
stale = FAIL semantics.

### 10.6 Provisioning (P9-06)

`backend/scripts/` user-provisioning CLI is the production user path (no default passwords,
no seed dependency in production); `make seed-demo` remains dev-only and refuses
ENVIRONMENT=production.

