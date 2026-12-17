# Handover — Phases 0–8 delivered; Phase 9 (production go-live prep) IN PROGRESS (2026-12-17)

Supersedes nothing; earlier phase evidence lives in `docs/TASKS.md` History and
`docs/TEST_RESULTS.md`. Phase 0–P8-07 reviews/acceptances are self-reviewed per ADR-013;
P8-08 onward (including the P9-03 and P9-05-wave remediation arcs) ran through the restored
independent pipeline per ADR-027. The Phase 9 close-out handover note will be appended at
phase completion per AGENTS.md §8 — this is an interim state update.

## Where we are

| Phase | State |
|---|---|
| 0 — Organisation | DONE (PM close-out 2026-11-30) |
| 1 — Foundation | DONE — auth/RBAC/audit, compose infra, CI (`make ci` = single source of gate truth), coverage floors |
| 2 — Actor management | DONE — actor/evidence/assessment domain + APIs + UI, supersede lineage, protected scopes |
| 3 — Ingestion | DONE — connector core + ATT&CK v20 / CISA KEV+advisories / NVD+EPSS / MISP / TAXII foundation; merge queue; health UI |
| 4 — Analytical engine | DONE — technique mappings, campaigns, relationship core + registry, correlation scan, diamond/killchain, attribution statements, weight-set scoring (KI-014 closed) |
| 5 — Visualisation | DONE — backend (graph/matrix/analytics feeds, widget registry + layout persistence) + frontend (P5-05 dashboard grid, P5-06 actor workspace w/ xyflow canvas, P5-07 matrix/timeline/targeting/vuln UIs). KI-017 egress outage resolved |
| 6 — Reporting | DONE — report domain/lifecycle w/ publish freeze, reference integrity, TLP export boundary (ADR-024 suite), md/json/docx/pdf export on shared block model (ADR-025), reports list + builder UI |
| 7 — Hardening | DONE — authz matrix audit + security probes (P7-01), perf indexes + docs/PERFORMANCE.md (P7-02), restore drill w/ checksum verification (P7-03), clean-clone deploy verification + demo seeder + image migration-asset fix (P7-04), final acceptance + KI triage + backup sidecar (P7-05) |
| 8 — KI remediation + execution-model transition | DONE (2026-12-14) — all 9 KI-remediation tasks closed (partition maintenance, updated_at trigger, connect-time SSRF gate, trusted-proxy rate limiting, no-committed-secrets, refresh resilience, queued connector execution, backup restore-drill automation, coverage greenlet config); ADR-027 re-enabled subagents and restored independent QA/PM gates — proven on P8-08 (first independent REJECT → red-first remediation → re-review ACCEPT → PM ACCEPT) |
| 9 — Production go-live prep | IN PROGRESS (2026-12-17) — 6 of 8 tasks PM-accepted (P9-01 target architecture/ADR-028, P9-02 TLS edge, P9-03 DB roles, P9-04 off-host backup, P9-05+05b ops dashboard + widget, P9-06 provisioning CLI); P9-07 daily ingestion in QA; P9-09 follow-ups + P9-08 rehearsal/go-no-go queued |

## Phase 8 close-out & operating notes (2026-12-14) — supersedes the P7 residual/follow-up lists below

### What Phase 8 changed

Every open or accepted-with-defect KI was dispositioned (details in ROADMAP Phase 8 + TASKS History): automated partition maintenance (0022 + first arq cron), users.updated_at trigger (0023), connect-time SSRF gate closing the rebinding TOCTOU, trusted-proxy XFF rate-limit keying (fail-closed), zero committed secrets (static-scan gate + per-run random demo passwords), refresh network resilience (fail-closed preserved), connector execution moved to the arq queue (202 + worker adoption + advisory-lock dedup), backup restore-drill automation with marker-guarded scratch identity + failure marker + monitoring hook (KI-020 → Mitigated), and coverage greenlet config (KI-015 resolved — HTTP-driven attribution 46.9%→92.0% for entity_merge_service; the fix also disproved KI-015's own control-module claim, amended honestly).

### Execution model (ADR-027) and the P8-08 proving ground

P8-08/P8-09 ran through the restored pipeline: specialist subagent → orchestrator verification (diffs read, suites re-run, live demos reproduced — no blind acceptance) → **independent** QA review → **independent** PM acceptance. P8-08 earned its keep immediately: independent QA REJECTed with 3 Majors, each reproduced by mutation or live destruction (a vacuous checksum-gate test; a drill that DROPped any identifier-safe database and reported OK; a KEEP-count typo that deleted every dump). Remediation was red-test-first (9 findings closed, including two implementer catches against the review itself: `$$` is PID 1 under `compose run`, and busybox `tr [:print:]` outputs nothing), the scoped re-review ACCEPTed with all proofs reproduced, and PM accepted after an independent suite re-run. Under the old self-review model these three would very likely have shipped as DONE. All P0–P8-07 work remains honestly labelled self-reviewed.

### Health at close-out

Backend: 699 tests (98 unit + 601 integration, incl. the 12-test backup-sidecar suite); ruff/mypy/bandit clean with echoed exit codes per task; QA re-review + PM acceptance independently re-ran the load-bearing suites. Frontend: 83 vitest passed, logic coverage ~96%. Coverage config now uses greenlet-aware tracing (P8-09). Final full-chain gate run: recorded in docs/TEST_RESULTS.md (2026-12-14).

### Residual open items (all Minor, all documented)

| item | state | revisit trigger |
|---|---|---|
| KI-020 residual: dumps same-host only; monitoring hook not wired to an alerting system | Mitigated (capture + drill + marker automated) | any production go-live |
| KI-021: leading-zero BACKUP_KEEP_COUNT misparse (octal / prune-subshell abort — safe direction, pruning silently skipped) | Open, non-blocking (PM-accepted disposition) | any future edit of scheduled-backup.sh |

### Priority follow-ups if work resumes

1. **MapLibre geo revisit** (carried from Phase 5/7): upgrade the targeting choropleth beyond ECharts if geo fidelity deepens.
2. **Production go-live prep** (if pursued): off-host backup copies + alert wiring (KI-020 residual), per-service DB roles (KI-003 wontfix revisit), proxy config for TRUSTED_PROXY_HOPS (KI-007 closure assumes exactly-N hops you own).
3. **KI-021 one-liner** (leading-zero rejection in the F-03 case pattern) — fold into the next scheduled-backup.sh touch.
4. No open Criticals or Majors anywhere in the register.

### Standing caveats for future maintainers

P8-08/P8-09 carry independent QA + PM acceptance (ADR-027); everything earlier (P0–P8-07) was self-reviewed per ADR-013 — treat those "DONE"s as "implemented + verified by the same agent" and re-verify anything load-bearing before trusting it operationally. Analytical integrity rules (AGENTS.md §5) apply to any new features: provenance, TLP preservation, no auto-attribution from shared infra alone.

## Phase 9 status (interim — 2026-12-17) — supersedes the Phase 8 follow-up items it consumes

Phase 9 (production go-live prep, ADR-028) is in flight. Delivered and PM-accepted so far:
**P9-01** target architecture (ADR-028, seven decisions) · **P9-02** TLS edge (Caddy overlay,
digest-pinned, rate-limit keying preserved) · **P9-03** least-privilege DB roles
(cti_api/cti_worker/cti_migrate — **closes the KI-003 note**) + secrets hardening ·
**P9-04** off-host backup (restic → S3-compatible; restore-from-S3 proven end-to-end;
**closes the KI-020 off-host leg**; folds KI-021) · **P9-05+05b** ops dashboard
(`ops-status.sh` seven-signal summary) + admin backup-status widget · **P9-06** user-
provisioning CLI (the production user path). **P9-07** (daily scheduled ingestion, arq crons)
is delivered and orchestrator-verified, in QA. Queue: **P9-09** (four accumulated Minor
follow-ups: F-06-03 seed-guard normalization, F-02-02 HSTS-value assertion, F-04-01 copy-time
checksum-gate pin, F-04-04 keep-test strengthening — all required before P9-08) → **P9-08**
(production rehearsal + go/no-go) → final full-chain `make ci` + push.

**Phase 8 follow-ups consumed:** "off-host backup copies + alert wiring (KI-020 residual)" —
off-host leg CLOSED (P9-04); alert wiring remains operator duty (ADR-028 d4 conscious launch
posture, revisit trigger = multi-operator/SLA/incident). "Per-service DB roles (KI-003
wontfix revisit)" — DELIVERED (P9-03). "KI-021 one-liner" — FOLDED (P9-04, red-first).
"MapLibre geo revisit" — still open (Phase 5/7 carry-over, unchanged).

**Health (as of P9-07 delivery):** backend unit 217 + integration 665 passed; frontend 94
vitest (logic coverage ~96%); authz matrix 323; ruff/mypy(86)/bandit/oxlint/tsc/gitleaks
clean. Three independent-gate arcs now in project history (P8-08, P9-03, P9-05 wave) — each
an independent QA REJECT with reproduced findings → red-first remediation → scoped re-review
ACCEPT → PM acceptance; the gates keep earning their keep (P9-05's QA caught a Major the
implementer's own header promised but missed; the P9-05 PM gate caught a time-dependent test
flake no prior gate hit).

**Standing operational item:** dev host Docker data volume 93% full — `ops-status` correctly
FAILs it; prune before backup-sidecar or ingestion workloads land (the tooling works as
designed; do not "fix" it to accommodate the host).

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

## Phase 5 frontend + Phase 6 progress (2026-12-03)

Egress recovered (KI-017 closed): all commits pushed to GitHub; npm deps installed. P5-05 dashboard
grid (server-side layout, optimistic-concurrency PUT with 409-refetch-not-clobber, four widgets +
/relationships review queue), P5-06 tabbed actor workspace (@xyflow/react canvas: showing-N-of-M
banner mirroring server degree_total semantics, per-node expand via new entity-rooted graph route,
pending edges dashed + in-place review) and P5-07 (two-channel ATT&CK matrix with drill-down, ECharts
campaign timeline, targeting choropleth with server-side sector filter and explicit unmapped-code
warning over a bundled world GeoJSON, vuln overview table) are DONE with full red→green evidence.

P6-05 DONE 2026-12-03 (red 4ef1bcc → green db749d2): docx/pdf renderers on the shared export_blocks() model, sharing the
published-only gate and TLP-filtered read path — **Phase 6 is complete**.

Health at this checkpoint: backend 622 passed; authz manifest 78 routes, matrix 319 passed; ruff /
mypy (exit-code verified) / bandit clean; coverage gate PASS (overall 93.88, services 91.61,
connectors 94.25). Frontend 79 vitest passed, tsc clean, logic coverage 95.93%.

Health after P6-05: backend 624 passed; ruff/mypy/bandit exit-code-verified clean; coverage gate PASS
(overall 93.89, services 91.73). Next in order: Phase 7 hardening — authz matrix audit, SSRF/injection/XSS
probes, perf/indexes, backup/restore drill, runbooks; revisit MapLibre decision there.

## Phase 6 progress (2026-12-02, superseded by section above except as history)

P6-01 report domain/lifecycle (publish freeze; re-draft author-or-admin), P6-02 reference integrity
(write-time validation + read-time label resolution), P6-03 TLP export boundary (three enforcement
points, one comparator — ADR-024), P6-04 stdlib md/json export and P6-06 reports list+builder UI are
DONE with full red→green evidence in TASKS.md.

Health at that checkpoint: backend 606 passed / 3 skipped; authz manifest 76 routes, matrix 311
passed; ruff/mypy (exit-code verified)/bandit clean; coverage gate PASS (services 91.71%). Frontend
46 vitest passed, tsc clean, logic coverage 96.51%. KI-018 recorded honestly: earlier "mypy clean"
claims under-read truncated gate output — fixed and hardened.


## Phase 7 close-out & operating guide (2026-12-03)

### What P7 actually changed under the hood — honest accounting

The final phase's value was mostly in what full-system verification *caught*, not new features:

- **`make migrate` had never worked** (P1→P4 defect): image lacked `alembic.ini`/`migrations/`; host-side habits masked it and the live dev DB sat at revision 0002 while scratch-DB test suites stayed green. Fixed + contract-pinned; clean-clone run is now the guard against this class of "works on my machine" drift.
- **First-ever full `make ci`** exposed frontend tsc errors hidden by incremental buildinfo (9 sites) — including react-grid-layout v2 silently ignoring top-level `cols/rowHeight`, i.e. dashboard row height 48 had never applied at runtime; test-stack redis missing `--databases 32`; backup-drill tests hardcoded to the dev stack.
- **e2e smoke** carried a stale P1-06 assertion for an element removed by the P5-05 redesign — suites must be re-run against live stacks between phases, not just unit-refreshed.

### Operating quickstart (details in docs/RUNBOOK.md)

```bash
cp .env.example .env && make api worker   # stack; then:
make migrate && make seed-demo            # fresh DB needs both before login works
# demo logins: demo-{admin,analyst,reader}@acme.example / password printed once by seed-demo (KI-010: nothing committed; never in production)
docker compose --profile backups up -d    # automated dump capture (see RPO caveats)
```

Verification entry points: `make ci` (all gates), `npm --prefix frontend run test:e2e` (live smoke),
`scripts/clean-clone-test.sh` (deploy-from-zero), `scripts/backup-drill.sh <db>` (restore integrity).

### Residual open items (all Minor, all documented)

| item | state | revisit trigger |
|---|---|---|
| KI-005 audit partitions end 2027-12 | Open — RUNBOOK has extension procedure | schedule before mid-2027 |
| KI-020 residual: no drill automation, no dump-failure alerting, dumps are same-host only | Open (capture automated; Major→Minor) | any production go-live |

Everything else is closed or explicitly accepted with rationale in KNOWN_ISSUES.md.

### Priority follow-ups if work resumes

1. **Queue connector execution** (KI-016): all collection still runs inline in the request and the arq worker carries only `noop_ping` — the registry/runner boundary makes this a transport swap, not a redesign. This is the single largest architectural debt.
2. Backup pipeline completion: drill automation + alerting + off-host copy (KI-020 residual).
3. SSRF connect-time IP pinning in `safe_http_url` (KI-019 hardening) before any multi-tenant or proxied deployment — which also requires fixing the socket-IP rate-limiter keying (KI-007).
4. Revisit MapLibre decision for geo fidelity if targeting analysis deepens (deferred from Phase 5).

### Standing caveats for future maintainers

All phase reviews/acceptances were **self-reviewed** per ADR-013 (no independent QA in this session) — treat "DONE" as "implemented + verified by the same agent", and re-verify anything load-bearing before trusting it operationally. Analytical integrity rules (AGENTS.md §5) apply to any new features: provenance, TLP preservation, no auto-attribution from shared infra alone.
