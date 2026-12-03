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

## Standing policies

TDD per ADR-005 · PM gate on every task · one LLM session at a time + 15-min autonomous backoff (ADR-008) · honest status in TASKS.md.

---

**Project status: COMPLETE (2026-12-03).** Phases 0–7 delivered; `make ci` green (unit 90 / integration 570 / authz 319 / vitest 80 / coverage gate), e2e smoke 4/4 vs live stack, clean-clone deploy PASS recorded. Residual open items are Minor and documented in KNOWN_ISSUES/RUNBOOK; priority follow-ups for any future work are listed in HANDOVER.
