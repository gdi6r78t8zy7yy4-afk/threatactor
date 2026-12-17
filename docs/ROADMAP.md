# Roadmap

Status: **v1.0 Accepted** (2026-11-30) — consolidated after six specialist reviews (`docs/reviews/01–06`).
Execution strictly sequential per AGENTS.md §1; effort-ordered, not calendar promises.

## Phase 0 — Development organisation · DONE (PM acceptance pending P0-13 close-out)

Delivered: 10 agents + 14 skills (discoverability proven live), AGENTS.md, core docs, six independent
reviews consolidated into ARCHITECTURE v1.0 and ADRs 009–011. Key review-driven changes: analyst-gated
entity resolution, attribution as first-class object, relationship review state + tier ceilings, edge-type
registry, protected-scope entity for target relevance, auth mode resolved (ADR-009), QA gates made blocking.

## Phase 1 — Foundation · DONE (2026-12-02)

**Entry gates (from R6-QA, must land before/at start):** `docs/TEST_STRATEGY.md` with worker/migration/
authz-matrix/canvas cases defined BEFORE first `[feat]` commit; auth ADR already Accepted; CI designed with
blocking stages incl. secrets scan + coverage floor + generated role×endpoint matrix suite.

Deliver: backend+frontend scaffolds, Compose infra (postgres/redis/api/arq-worker), Alembic baseline incl.
core tables from ARCHITECTURE §4 vocabularies, auth per ADR-009 (cookie sessions + bearer API tokens, argon2,
rotation/reuse-detection, rate limit on Redis), RBAC+clearance model, error envelope + audit hooks (auth events,
denials, mutations), structured logging, CI pipeline, Makefile.

Acceptance: documented commands start app · fresh-DB migrate works · login/refresh/logout incl. reuse-detection
tests · role×endpoint denial matrix green · `/healthz`+`/readyz` · authenticated shell renders vs real API · CI green.

## Phase 2 — Threat actor management · DONE (2026-12-02)

Actor CRUD, aliases w/ provenance, external IDs, classification/motivations (MotivationStatus), targeting,
capabilities, evidence-linked assessments with revision lineage (`supersedes_id`, assessor_type, weights_version),
**ProtectedScope/PIR config**, controlled confidence enums enforced at schema.
Acceptance: create/edit/search actors; multi-alias w/ source per alias; every assessment carries full audit fields;
history preserved & queryable; tests green incl. vocabulary rejection cases.

## Phase 3 — Intelligence ingestion · DONE (2026-12-02)

Delivered: connector core w/ central SSRF guard + FetchPolicy caps + partitioned collection_run log; ATT&CK pinned v20, CISA KEV/advisories, NVD+EPSS per-field lineage, MISP (external_ref idempotency, TLP preserved), TAXII 2.1 client foundation; candidate-only entity resolution w/ admin-approved reversible merges; ingestion health UI w/ admin triggers. Live smokes green when egress available (skip-on-no-egress policy). See TASKS History + TEST_RESULTS rows.

Connector framework (SSRF allow-list + caps in base ABC), MITRE ATT&CK STIX pinned v20, CISA KEV/advisories, NVD,
EPSS, MISP, TAXII foundation; normalisation → **candidate-only** entity resolution with `entity_merge` approval queue
(never auto-merge actors); Source reliability + upstream lineage; collection run log/health UI.
Acceptance: ≥4 public sources ingested for real · idempotent dedup proven by re-run test · failed runs recoverable ·
provenance+reliability on every record · connector tests = recorded fixtures + SSRF/malformed/429 negative fixtures + live smoke each.

## Phase 4 — Analytical engine · DONE (2026-12-02)

Delivered: technique_mapping full granularity (sub-technique FK, tactic/matrix, name snapshots, inference basis,
deprecated-flag-on-read), campaigns CRUD w/ archive-only removal + provenance links, polymorphic relationship
core w/ versioned edge-type registry (per-type tier ceilings, DB CHECK rule⇒suspected) and review lifecycle
(accept/reject/suppress w/ suppression signatures), deterministic correlation scan minting capped suspected
candidate edges idempotent via partial unique index (ADR-019), diamond_instance phase chains + role links,
killchain_observation w/ observed|absent|unassessable states, attribution_statement as the ONLY attribution
surface (ACH matrix write-validated, level-only mutation w/ mandatory audited rationale — ADR-020), weight-set
registry + per-dimension threat scoring w/ honest nulls and assessment version pinning closing KI-014 (ADR-021).
Negative tests prove no edge→attribution promotion path. See TASKS History + TEST_RESULTS rows.

TechniqueMapping full granularity (sub-technique/tactic/matrix, name snapshot, deprecation flow, inference basis),
Diamond role-typed vertices + meta-characteristics + threads, KillChain observation_state, campaigns CRUD/linking,
edge-type registry + correlation rules capped at `suspected` with review queue + suppression, **AttributionStatement**
workspace (ACH matrix persisted), scoring w/ weight-set versioning.
Acceptance: end-to-end actor analysis possible · every relationship inspectable to evidence incl. rule id · pending-edge
queue works incl. suppression persistence across runs · negative tests prove no auto-attribution/auto-merge · attribution
only via AttributionStatement with hypotheses + alternatives.

## Phase 5 — Visualisation · DONE (2026-12-03) — P5-01..P5-07 complete; KI-017 egress outage resolved; dashboard grid, actor workspace canvas, matrix/timeline/targeting/vuln UIs

Dashboard (react-grid-layout, versioned server-side widget schemas), actor detail workspace tabs, React Flow graph
with **truncation contract** (`truncated`/`degree_total`, "showing N of M", expand affordance; depth default 2/max 4,
cycle guard), ATT&CK matrix w/ two-channel encoding (observed/inferred ≠ confidence ramp) + drill-down, campaign
timeline, targeting map via **ECharts geo** (MapLibre deferred — revisit Phase 7), vuln overview, collection status.
Acceptance: real DB data · filters/drill-down work · truncation always surfaced · loading/error/empty states · Playwright smoke green.

## Phase 6 — Reporting · DONE (2026-12-03) — P6-01..P6-06 complete; docx/pdf export on shared block model (ADR-025); TLP boundary suite green

Strategic/operational/tactical generation from live data, templates, PDF+DOCX export, references preserved,
fact/claim/assessment/hypothesis labelling, confidence statements, **TLP export-boundary enforcement** (report at
level X provably excludes higher markings — dedicated test suite).
Acceptance: reports complete & readable; exports opened and verified; boundary tests green.

## Phase 7 — Hardening · DONE (2026-12-03) — P7-01..P7-05 complete; authz matrix audit + SSRF/injection/XSS probes, perf indexes (docs/PERFORMANCE.md), restore drill recorded, clean-clone deploy verified, RUNBOOK final state, all KIs dispositioned

Security review incl. authz matrix audit + SSRF/injection/XSS probes, perf tuning/indexes, backup/restore drill,
monitoring polish, runbooks, final acceptance suite. Revisit MapLibre decision here if geo fidelity warrants.
Acceptance: no open Criticals · clean-clone deploy documented · restore drill recorded.

## Phase 8 — KI remediation + execution-model transition · DONE (2026-12-14) — P8-01..P8-09 complete; every open/accepted KI dispositioned; ADR-027 restores the independent pipeline

Registered 2026-12-03 by PM per user directive: fix all remaining known issues one-by-one under the same TDD/PM-gate pipeline. Delivered: automated partition maintenance for audit_log+collection_run (migration 0022 + first real arq cron job — KI-005); users.updated_at DB trigger (0023 — KI-006, issue was worse than recorded); connect-time SSRF gate closing the DNS-rebinding TOCTOU (KI-019); trusted-proxy XFF rate-limit keying with fail-closed fallback (KI-007); zero committed secrets with a static-scan gate (KI-010); refresh network resilience with fail-closed preservation (KI-011); connector execution moved to the arq queue (KI-016 — migration 0024, advisory-lock dedup after the partitioned-unique-index pivot); backup restore-drill automation + failure marker (KI-020 → Mitigated — marker-guarded scratch identity, checksum-first drill, status file, monitoring hook); coverage greenlet config (KI-015 resolved — HTTP-driven attribution 46.9%→92.0%, plus an honest correction disproving KI-015's own control-module claim). Execution model: ADR-027 (2026-12-14) re-enabled subagents (user request queue removed the one-query constraint), restoring independent QA/PM gates. **P8-08 is the pipeline's proving ground: the first task REJECTed by independent QA (3 Majors, each reproduced with real mutations and real DB destruction) and fully remediated red-test-first (9 findings closed, re-review ACCEPT, PM ACCEPT).** Residuals: KI-020 off-host copies + alert wiring (operator duty, production-go-live trigger), KI-021 leading-zero KEEP misparse (Minor, non-blocking).

## Phase 9 — Production go-live prep · IN PROGRESS (registered 2026-12-16; ADR-028)

Registered from the user-approved plan discussion (2026-12-16) and consolidated into ADR-028
(seven decisions: TLS edge, scheduled ingestion cadence, backup off-host leg, manual-check
alerting posture, provisioning path, least-privilege DB roles, secrets injection). Tasks:
P9-01 target-architecture ADR · P9-02 TLS edge (Caddy overlay, digest-pinned) · P9-03
least-privilege DB roles (cti_api/cti_worker/cti_migrate) + secrets hardening · P9-04
off-host backup (restic → S3-compatible, restore-from-S3 proof) · P9-05+05b ops dashboard
(ops-status.sh) + admin backup-status widget · P9-06 user-provisioning CLI (production path) ·
P9-07 daily scheduled ingestion (arq crons) · P9-08 production rehearsal + go/no-go ·
P9-09 minor hardening follow-ups (all pre-P9-08).

**State (2026-12-17):** P9-01, P9-02, P9-03, P9-04, P9-05 (+05b), P9-06 **DONE** (PM-accepted).
P9-07 **REVIEW** (delivered, orchestrator-verified, QA gate pending). P9-09 + P9-08 READY
(P9-09 must land before the P9-08 rehearsal). Notable: three independent-gate arcs in project
history (P8-08, P9-03, P9-05 wave) — each an independent QA REJECT with reproduced findings →
red-first remediation → scoped re-review ACCEPT → PM acceptance; KI-020's off-host leg CLOSED
(alert-wiring leg remains operator duty per ADR-028 d4); KI-021 folded; new residuals recorded
(KI-026 suite-skip-on-CI, KI-027 bootstrap-against-shared-cluster, KI-028 catalogue role
visibility, KI-029 ingest-signal granularity). Standing operational item: dev host data volume
93% full — `ops-status` correctly FAILs it; prune before backup-sidecar workloads.

## Standing policies

TDD per ADR-005 · PM gate on every task · one LLM session at a time + 15-min autonomous backoff (ADR-008) · honest status in TASKS.md.

---

**Project status: Phase 9 in progress (2026-12-17).** Phases 0–8 delivered and accepted; Phase 9 (production go-live prep) — six of eight tasks PM-accepted, daily scheduled ingestion in QA, the P9-09 follow-ups and the P9-08 production rehearsal + go/no-go queued. The go/no-go decision itself is P9-08's deliverable. Prior full-chain `make ci` run: recorded in docs/TEST_RESULTS.md (2026-12-14); the Phase 9 close will record a fresh one. P8-08/P8-09/P9-03/P9-05-wave carry independent QA + PM acceptance per ADR-027; earlier phases were self-reviewed per ADR-013 (honest labelling throughout).
