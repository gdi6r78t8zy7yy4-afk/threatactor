# Handover — Phase 5 backend complete, frontend blocked (2026-12-02)

Supersedes nothing; earlier phase evidence lives in `docs/TASKS.md` History and
`docs/TEST_RESULTS.md`. All reviews/acceptances are self-reviewed per ADR-013.

## Where we are

| Phase | State |
|---|---|
| 0 — Organisation | DONE (PM close-out 2026-11-30) |
| 1 — Foundation | DONE — auth/RBAC/audit, compose infra, CI (`make ci` = single source of gate truth), coverage floors |
| 2 — Actor management | DONE — actor/evidence/assessment domain + APIs + UI, supersede lineage, protected scopes |
| 3 — Ingestion | DONE — connector core + ATT&CK v20 / CISA KEV+advisories / NVD+EPSS / MISP / TAXII foundation; merge queue; health UI |
| 4 — Analytical engine | DONE — technique mappings, campaigns, relationship core + registry, correlation scan, diamond/killchain, attribution statements, weight-set scoring (KI-014 closed) |
| 5 — Visualisation | IN PROGRESS — backend DONE (P5-01 graph feed, P5-02 matrix feed, P5-03 analytics feeds, P5-04 widget registry + layout persistence); P5-05..07 frontend blocked on npm egress (KI-017) |

## Phase 5 backend close-out (P5-01..P5-04)

- **Graph truncation contract** (P5-01): `GET /actors/{id}/graph?depth=` — per-node
  `degree_total`/`truncated` + global flag make "showing N of M" computable from the payload at
  any depth, including a depth-0 root with hidden neighbours. NEIGHBOUR_CAP=5; visited-set BFS +
  induced-edge pass closes cycles without repeating nodes; accepted+pending edges only.
- **Two-channel matrix** (P5-02): observed = analyst/source-asserted mappings, inferred =
  rule-derived — provenance channel, deliberately NOT the confidence ramp. Migration 0018 made
  `inference_basis` part of mapping identity (ADR-022) so both channels coexist; exact-duplicate
  409 semantics preserved verbatim. Deprecated techniques stay visible, flagged.
- **Analytics read-models** (P5-03): timeline bounds are *recorded involvement* spans, not claims
  about campaign reality — label accordingly in UI. Archived actors excluded from every
  aggregation; enrichment LEFT JOINs keep unenriched rows with nulls.
- **Dashboard persistence** (P5-04): widget registry seeded by migration 0019 (not app boot);
  layout PUT is optimistic-concurrency (`expected_version` → 409, never last-write-wins),
  self-scoped for every role, audit-logged. Grid bounds + duplicate keys rejected at the pydantic
  boundary; unknown widget_key rejected against the registry in-service — rejected writes persist
  nothing.
- **Infra:** redis now runs `--databases 32` (default 16 exhausted by per-module test DBs;
  dashboard uses /17). Test DB index map extended: /1 feeds, /2 matrix, /17 dashboard.

## Phase 4 essentials for the next engineer

- **Three independent confidence caps** (ADR-018): per-edge-type `tier_ceiling` in
  `edge_type_registry` enforced in service; rule-minted edges ⇒ `suspected` by DB CHECK
  (`created_by LIKE 'rule:%'`); third-party claims capped at `suspected` via `asserting_party`.
  Manual `confirmed` requires ≥1 evidence ref. Any new edge type must declare a ceiling.
- **No auto-attribution, structurally** (ADR-020): `attribution_statement` is the only surface
  expressing attribution; edges have no promotion verb (negative test asserts accepting an
  `attributed-to-claim` edge leaves statement count unchanged). Level changes go through
  POST /{id}/level with mandatory rationale, audited verbatim. Statement fields are immutable.
- **Scan idempotency** (ADR-019): partial unique index `uq_relationship_rule_pair` + INSERT ON
  CONFLICT DO NOTHING; scans are stateless and concurrency-safe. Suppression signatures are
  checked in both orientations — a suppressed pair is never re-minted.
- **Scoring honesty** (ADR-021): no composite number exists anywhere; dimensions carry formula
  rationales and nulls for unassessable inputs. Assessments pin `weights_version` at creation —
  activating a new weight set must never move historical pins (regression test proves it).
- **Enum naming:** two attribution vocabularies coexist deliberately — `attribution_level`
  (actor status, since 0001) and `statement_attribution_level` (P4-06 statements). Check for
  collisions before `CREATE TYPE`.
- **Test infra (additions):** FastAPI returns 405 only when the path exists with other methods —
  "no mutation surface" tests need a GET on the path first. Service-tier direct-call tests in
  `tests/test_analytical_services.py` are the KI-015 mitigation for coverage misattribution on
  HTTP-driven async services; new services get one there. Raw-SQL seeds must satisfy full NOT NULL
  surface (e.g. `attack_technique.source_name`, `assessment.weights_version`).
- **Carried from Phase 3:** runner discipline, external_ref idempotency, ATT&CK pinned v20,
  candidate-only merges, hermetic DNS stub in conftest, per-module Redis DB numbers, authz
  manifest regeneration + explicit declaration for every new route.

## Health at close-out

Backend: 510 tests passed / 3 skipped (live smokes when egress down). ruff/mypy/bandit clean.
Coverage gate PASS — overall 92.87%, services 89.49%, connectors 94.09%.
Frontend: 42 vitest passed, logic coverage 96.05%; tsc/oxlint/build clean.
Open minors: KI-015 (coverage measurement only), KI-016 (CI PR-side baseline download unexercised).

## Known operational note

Git push to GitHub blocked by host DNS outage since P3-04 green; retry automation reschedules
every 15 min. All Phase 3 close-out + all of Phase 4 is committed locally and safe.

## Phase 6 progress (2026-12-02, in flight)

P6-01 report domain/lifecycle (publish freeze; re-draft author-or-admin), P6-02 reference integrity
(write-time validation + read-time label resolution), P6-03 TLP export boundary (three enforcement
points, one comparator — ADR-024), P6-04 stdlib md/json export and P6-06 reports list+builder UI are
DONE with full red→green evidence in TASKS.md. P6-05 PDF/DOCX remains BLOCKED: pip egress is down
(same DNS outage as KI-017); react-grid-layout/@xyflow/react/echarts/maplibre-gl likewise absent for
P5-05..P5-07 — all four viz libs confirmed missing from node_modules.

Health at this checkpoint: backend 606 passed / 3 skipped; authz manifest 76 routes, matrix 311
passed; ruff/mypy (exit-code verified)/bandit clean; coverage gate PASS (services 91.71%). Frontend
46 vitest passed, tsc clean, logic coverage 96.51%. KI-018 recorded honestly: earlier "mypy clean"
claims under-read truncated gate output — fixed and hardened.

When egress returns, in order: git push (all commits since P3-04), npm install the four viz deps →
P5-05..P5-07; pip install export deps → P6-05; then Phase 6 close-out + Phase 7 hardening.
