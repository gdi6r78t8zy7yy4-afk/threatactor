# Test Results

Notable full-suite runs. Evidence contract per TEST_STRATEGY.md — commands from own execution.

| Date | Scope | Command | Result |
|---|---|---|---|
| 2026-12-01 | P1-03 red phase | `pytest tests/test_migrations.py -q` | 9 failed / 2 vacuous-green (pre-schema) — commit 1c0b451 |
| 2026-12-01 | P1-03 green + regression | `pytest -q`; ruff; mypy --strict app; bandit | 47 passed; clean; clean; exit 0 — commit c0296fc |
| 2026-12-01 | P1-02 infra smoke (orchestrator re-run) | `bash scripts/compose-smoke.sh` | 7/7 PASS, stack healthy |

| 2026-12-01 | P1-04 red phase | `pytest tests/test_auth.py -q` | 10 errors pre-implementation — commit 1272372 |
| 2026-12-01 | P1-04 green + regression | `pytest -q`; ruff; mypy --strict app; bandit | 57→62 passed across cycles; all clean — commits a14f8c2, 7654959, 79eb306 |
| 2026-12-01 | P1-04 live-stack smoke | rebuilt compose api/worker; curl login/me/bad-login on :8000 | cookie flags HttpOnly/SameSite=strict (csrf readable), /me 200 via session, bad login 401 |
| 2026-12-01 | P1-05 red phase | `pytest tests/test_authz.py tests/test_tlp.py -q` | 16 failed / 1 error pre-implementation — commit 680d620 |
| 2026-12-01 | P1-05 green + regression | `pytest -q`; ruff; mypy --strict app; bandit | 49 → 111 passed across cycles; all clean — commits 680d620, 99e592a |
| 2026-12-02 | P1-06 backend red (list endpoint) | `pytest tests/test_auth.py::test_api_token_list_endpoint -q` | 1 failed pre-implementation — commit 6fe6771 |
| 2026-12-02 | P1-06 backend green + regression | `pytest -q`; ruff; mypy --strict app; bandit | 116 passed; clean; clean; exit 0 — commits ddfdc8b, 5c53b52 |
| 2026-12-02 | P1-06 frontend red phase | `npx vitest run` (contract only) | 4 files / collection-fail pre-impl — commit bb9706c |
| 2026-12-02 | P1-06 frontend green + gates | `npx vitest run`; `npx tsc -b`; `npx eslint .` | 19 passed; clean; clean — commit 0496895 |
| 2026-12-02 | P1-06 e2e live-stack smoke | `npx playwright test` (vite preview :4173 → real API, compose) | 4 passed — commit 5c53b52 |

| 2026-12-02 | P1-07 coverage-gate red phase | `pytest tests/test_check_coverage.py -q` | 5 failed / 1 passed (script absent) — commit 1db0378; baseline-emission red 2 failed — eebfb56 |
| 2026-12-02 | P1-07 coverage-gate green | `pytest tests/test_check_coverage.py -q`; ruff | 6 passed → 8 passed after --emit-baseline; clean — commits 7ef07f2, fedf463 |
| 2026-12-02 | P1-07 tier split + full regression | `pytest -q -m "not integration"` / `-m integration`; ruff app+scripts+tests; mypy --strict | 58 passed (no services) / 70 passed vs test stack; all clean — commit 6b6c180 |
| 2026-12-02 | P1-07 unlisted-route gate proof | add probe route → `make authz-matrix` → revert → rerun | 2 failed (undeclared/stale drift on GET /api/v1/__ci_gate_probe__) → 43 passed after revert |
| 2026-12-02 | P1-07 full local CI reproduction | `make ci` (all stages, ephemeral compose test stack) | all gates green: unit 58, alembic-fresh 11, integration 70, authz-matrix 43, security clean (bandit/pip-audit/npm audit/gitleaks 49 commits), coverage overall 88.59 / services 99.08 / frontend-logic 98.14 |

| 2026-12-02 | P2-01 actor core migration contract | `pytest tests/test_actor_migration.py -q` | red 11 errors → green 12 passed; regression 142 — commits ac4cd1c/c85d479 |
| 2026-12-02 | P2-02 evidence/assessment migration contract | `pytest tests/test_evidence_assessment_migration.py -q` | red 16 failed → green 16 passed; regression 158 — commits cb0772d/ebb1ed9 |
| 2026-12-02 | P2-03 actors API (RBAC/search/pagination) | `pytest tests/test_actors_api.py -q`; authz matrix | red 11 failed → green 13 passed; matrix 91 passed; regression 219 — commits 726d02e/c5cc7c4 |
| 2026-12-02 | P2-04 assessments lineage + protected scopes | `pytest tests/test_assessments_api.py -q`; authz matrix; bandit | red 10 failed → green 12 passed; matrix 26 routes × roles; regression 251 — commits 2a2de34/c42527a/a0720df |

| 2026-12-02 | P2-05 actor UI + api helpers | `vitest run --coverage` | red 9 fail + module-missing → green 36 passed; logic coverage 95.8%; tsc/oxlint/build clean — commits bd2b3de/green |

| 2026-12-02 | P3-01 connector core (SSRF/policy/run-log) | `pytest tests/test_connector_core.py -q` | red 15 failed → green 21 passed; regression 272 — commits 70cfef8/1b0f94e |
| 2026-12-02 | P3-02 ATT&CK connector (pinned v20) | `pytest tests/test_mitre_attack.py -q` (+live smoke) | red fixture-parse failures → green incl. idempotent re-run + live vs pinned tag; regression 277 — commits 414e999/78c9b94/aaef129 |
| 2026-12-02 | P3-03 CISA KEV + advisories | `pytest tests/test_cisa.py -q` (+live KEV smoke) | red → green: skip/garbage semantics, natural-key idempotency, partial/failed run states; regression 285 — commits c61185a/1c952c3 |
| 2026-12-02 | P3-04 NVD + EPSS enrichment | `pytest tests/test_nvd_epss.py -q` (+bounded live smoke) | red → green: pagination to totalResults, 503 backoff, per-field lineage both directions; regression 294; connectors cov 94.46% — commits 79b42e7/8ec7be6 |
| 2026-12-02 | P3-05 MISP + TAXII foundation | `pytest tests/test_misp_taxii.py -q`; bandit; live smokes skip/fail policy | red → green: TLP from tags, external_ref idempotency, API-key-absent assertions, malformed bundle rejection; regression 303 passed/3 skipped; connectors cov 94.88% — commits 2175c79/581de1b |
| 2026-12-02 | P3-06 entity merge queue (API + service tier) | `pytest tests/test_entity_merges.py tests/test_entity_merge_service.py -q`; authz matrix; bandit/mypy | red 9 fail → green 9+5 passed; matrix w/ 5 new routes × roles; regression 337 passed/3 skipped; services cov 90.02% (entity_merge_service 96.5%) — commits c95b3a9/aead0ef |

| 2026-12-02 | P3-07 ingestion health (API + UI) | `pytest tests/test_runs_api.py -q`; authz matrix; `vitest run --coverage` | red 7 fail/1 pass + 6 UI fail → green 8 passed; matrix 151 passed w/ 3 new routes declared; Runs UI 6 passed; regression 357 passed/3 skipped; gate PASS — commits 47c893a/19f8ad0 |

| 2026-12-02 | P4-01 technique mappings (API) | `pytest tests/test_technique_mappings.py -q`; authz matrix; full regression + coverage gate | red 5 fail/1 pass → green 6 passed; matrix 161 passed w/ 3 new routes declared; regression 375 passed/3 skipped; gate PASS — commits d578011/f340a9c |

| 2026-12-02 | P4-02 campaigns (API + service tier) | `pytest tests/test_campaigns.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 5 fail → green 5 passed + 4 service-tier; matrix 184 passed w/ 6 new routes declared; regression 408 passed/3 skipped; gate PASS — commits a3d97aa/6b9e036 |

| 2026-12-02 | P4-03 relationships + edge-type registry (API + service tier) | `pytest tests/test_relationships.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 6 fail → green 6 passed (+2 service-tier); matrix 197 passed w/ 3 new routes declared; regression 428 passed/3 skipped; gate PASS — commits 2b175a7/6e1e98f |

| 2026-12-02 | P4-04 correlation rule scans (API + service tier) | `pytest tests/test_correlation_rules.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 5 fail → green 5 passed (+1 service-tier); matrix 204 passed w/ 2 new routes declared; regression 442 passed/3 skipped; gate PASS — commits 3dfa2d2/6855f2a |

| 2026-12-02 | P4-05 diamond + killchain (API + service tier) | `pytest tests/test_diamond_killchain.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 4 fail → green 4 passed (+1 service-tier); matrix 223 passed w/ 5 new routes declared; regression 467 passed/3 skipped; gate PASS — commits 4dd2882/b0336b0 |

| 2026-12-02 | P4-06 attribution statements + ACH (API + service tier) | `pytest tests/test_attribution.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 5 fail → green 5 passed (+1 service-tier); matrix 244 passed w/ 5 new routes declared; regression 493 passed/3 skipped; gate PASS — commits 9eba9c0/286fb7f |

| 2026-12-02 | P4-07 weight sets + threat scoring (API + service tier) | `pytest tests/test_scoring.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 4 fail → green 4 passed (+1 service-tier); matrix 255 passed w/ 3 new routes declared; regression 510 passed/3 skipped; gate PASS — commits eecff08/0ddfafd |

| 2026-12-02 | P5-01 graph feed w/ truncation contract (API + service tier) | `pytest tests/test_graph.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 5 fail → green 5 passed (+1 service-tier); matrix 260 passed w/ 1 new route declared; regression 520 passed/3 skipped; gate PASS — commits 639a9f9/37fa8f8 |

| 2026-12-02 | P5-02 ATT&CK matrix two-channel feed (API + service tier) | `pytest tests/test_attack_matrix.py tests/test_technique_mappings.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 2 fail → green 2 passed (+1 service-tier, P4-01 suite re-verified); matrix 259 passed w/ 1 new route declared; regression 527 passed/3 skipped; gate PASS — commits 9e173f2/f6bf5b5 |

| 2026-12-02 | P5-03 analytics read-models (API + service tier) | `pytest tests/test_analytics_feeds.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 3 fail → green 3 passed (+1 service-tier); matrix 274 passed w/ 3 new routes declared; regression 543 passed/3 skipped; gate PASS — commits 68cde8c/477b83f |

| 2026-12-02 | P5-04 widget registry + dashboard layout persistence (API + service tier) | `pytest tests/test_dashboard.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 4 fail → green 4 passed (+1 service-tier); matrix 287 passed w/ 3 new routes declared; regression 560 passed/3 skipped; gate PASS — commits 20f2b85/7962e8d |

| 2026-12-02 | P6-01 report domain + lifecycle (API + service tier, incl. authority-fix cycle) | `pytest tests/test_reports.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 3 fail → green 3 passed; self-review catch: redraft-authority red 1 fail → green (4 passed); matrix 310 passed w/ 6 new routes declared; regression 589 passed/3 skipped; gate PASS — commits e53cca4/67377e9 + 2c7d3e7/153ba6a |

| 2026-12-02 | P6-02 section reference integrity + label resolution (API + service tier) | `pytest tests/test_reports.py tests/test_analytical_services.py -q`; full regression + coverage gate (no new routes — authz unchanged) | red 2 fail → green 2 passed (+1 service-tier); matrix stays 310 passed; regression 592 passed/3 skipped; gate PASS — commits 9cc1f01/816a4dc |

| 2026-12-02 | P6-03 TLP export-boundary enforcement (dedicated suite + service tier) | `pytest tests/test_tlp_boundary.py tests/test_reports.py tests/test_analytical_services.py -q`; full regression + coverage gate; mypy w/ exit code | red 4 fail → green 4 passed (+1 service-tier); matrix sweep all 16 marking pairs pass vs independent oracle; no new routes (authz unchanged); regression 597 passed/3 skipped; KI-018 graph_service mypy debt fixed (60fa5fc) — MYPY:0 verified; gate PASS — commits 4f1d0e1/b48a005 |

| 2026-12-02 | P6-04 md/json export (API + service tier) | `pytest tests/test_reports.py tests/test_analytical_services.py -q`; authz matrix; full regression + coverage gate | red 4 fail → green 4 passed (+1 service-tier); matrix 311 passed w/ 1 new route declared; byte-stability asserted via repeat-fetch equality; regression 606 passed/3 skipped; LINT/MYPY:0/BANDIT:0; gate PASS — commits 0c422dc/d4b605f |

| 2026-12-02 | P6-06 reports list + builder UI (frontend, msw) | `vitest run tests/reports.test.tsx`; full frontend suite w/ coverage; `tsc --noEmit` | red 4 fail → green 4 passed; suite 9 files/46 tests pass; tsc clean; coverage summary 96.51% stmts (floor 80%) — commits bb2fc0b/07bcb79 |
| 2026-12-03 | P5-05 dashboard grid + review queue (backend aux feed) | `pytest tests/test_analytics_feeds.py -k top_actors`; authz matrix; full backend | red 2 failed → green 2 passed; matrix 315 passed (78 routes); regression 615 passed — commits c4a3fca/6fb1a6f |
| 2026-12-03 | P5-05 dashboard grid + review queue (frontend, msw) | `npx vitest run tests/dashboard.test.tsx tests/relationships.test.tsx`; full suite; `tsc --noEmit` | red 12 failed → green 12 passed; suite 58 passed; tsc clean — commit 6fb1a6f |
| 2026-12-03 | P5-06 entity graph route (backend) | `pytest tests/test_graph.py -q`; authz matrix | red 2 failed → green 7 passed; matrix 319 passed — commits 765d67b/742eb40 |
| 2026-12-03 | P5-06 workspace tabs + xyflow canvas (frontend) | `npx vitest run tests/workspace.test.tsx tests/graphModel.test.ts`; full suite; `tsc --noEmit` | red 7+4 failed → green 11 passed; suite 69 passed (actors.test.tsx updated for tab restructure); tsc clean — commit ec7670a |
| 2026-12-03 | P5-07 targeting sector filter (backend) | `pytest tests/test_analytics_feeds.py -q` | red 1 failed → green 6 passed; regression 622 passed — commits e2f0ae0/dd95028 |
| 2026-12-03 | P5-07 timeline/choropleth/vulns/matrix UIs (frontend) | `npx vitest run tests/analyticsCharts.test.ts tests/analyticsPages.test.tsx tests/matrix.test.tsx`; full suite w/ coverage; `tsc --noEmit` | red 6 failed → green 13 passed; suite 79 passed; frontend_logic coverage 95.93% (floor 80%); tsc clean — commit 0cff1cf |
| 2026-12-03 | P5-05..07 quality gates | `ruff check app tests scripts`; `mypy app`; `bandit -q -r app` (exit codes echoed per KI-018) | RUFF:0 (after E501 fix in-cycle); MYPY:0 (81 files); BANDIT:0; coverage gate PASS overall 93.88 / services 91.61 / connectors 94.25 |
| 2026-12-03 | P6-05 docx/pdf export (API + service tier) | `pytest tests/test_reports.py -q` | red 3 failed → green 12 passed; docx parsed back via python-docx, pdf magic+media type, draft loop covers md/json/docx/pdf — commits 4ef1bcc/db749d2 |
| 2026-12-03 | P6-05 quality gates + regression | `pytest -q`; `ruff check app tests scripts`; `mypy app`; `bandit -q -r app` (exit codes echoed per KI-018) | 624 passed; RUFF:0 MYPY:0 BANDIT:0; coverage gate PASS overall 93.89 / services 91.73 |
| 2026-12-03 | P7-01 SSRF probe matrix (unit tier) | `pytest tests/test_ssrf_probes.py -q` | red 1 failed (userinfo probe design flaw — ambient DNS dependence, redesigned) → green 16 passed |
| 2026-12-03 | P7-01 API security probes + headers middleware | `pytest tests/test_api_security_probes.py -q` | red 4 failed (1 genuine: missing headers; 3 harness bugs of my own making) → green 5 passed — commit 58915bf |
| 2026-12-03 | P7-01 full regression + gates | `pytest -q`; ruff/mypy/bandit (exit codes echoed); vitest+tsc; coverage gate | backend 645 passed; RUFF/MYPY/BANDIT:0; frontend 80 passed, tsc clean; gate PASS overall 93.96 / connectors 94.57 |
| 2026-12-03 | P7-02 perf index tests (integration tier) | `pytest tests/test_perf_indexes.py -q` | red 1 failed (indexes absent) → green 2 passed; migration reversibility upgrade/downgrade/re-upgrade exit codes 0/0/0 |
| 2026-12-03 | P7-02 before/after EXPLAIN harness | `.venv/bin/python scripts/perf_explain.py` | vuln_overview −89% (index scan), targeting sector filter −20%; control +9% = noise floor; all numbers transcribed to docs/PERFORMANCE.md |
| 2026-12-03 | P7-02 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit; coverage gate | backend 647 passed (one cov-run flake rerun green); RUFF/MYPY/BANDIT:0; gate PASS overall 93.96 |
| 2026-12-03 | P7-03 backup drill tests (integration tier) | `pytest tests/test_backup_drill.py -q` | red 3 failed (no script) → green 3 passed — full drill, DELETE tamper, silent-UPDATE tamper all detected |
| 2026-12-03 | P7-03 live dev-DB drill | `DROP_AFTER=1 bash scripts/backup-drill.sh threatactors` | exit 0 — CHECKSUMS MATCH (31 tables, 45 rows); output recorded in docs/RUNBOOK.md |
| 2026-12-03 | P7-03 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 650 passed; RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P7-04 demo seeder tests (integration tier) | `pytest tests/test_seed_demo.py -q` | red 3 failed → green 5 passed (populate, idempotent, refuse-production, EmailStr pin, Dockerfile contract) |
| 2026-12-03 | P7-04 clean-clone deploy verification | `bash scripts/clean-clone-test.sh` | exit 0 — fresh clone → compose up → migrate → seed → healthz/readyz 200 → demo login OK → actors total=4; verbatim output in docs/RUNBOOK.md |
| 2026-12-03 | P7-04 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 655 passed; RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P7-05 full gate chain (final) | `make ci` ×2, exit codes echoed | CI:0 — unit 90, alembic-fresh 11, integration 570, authz 319, vitest 80, coverage gate PASS |
| 2026-12-03 | P7-05 Playwright smoke vs live seeded stack | `npm run test:e2e` ×2 (pre/post logging changes) | E2E:0 — 4 passed; stale session-summary assertion replaced with current-shell check |
| 2026-12-03 | P7-05 KI-fix tests (logging + backup sidecar contracts) | `pytest tests/test_logging.py tests/test_backup_drill.py -q` | red 6f66c0f/d2217c3 → green; live verification: worker single-emission, uvicorn JSON logs, first sidecar dump valid |
| 2026-12-03 | P7-05 KI-008 assertion teeth | mutation check — revoke audit write removed → test fails; restored → passes | failed then passed as expected |
| 2026-12-03 | P8-01 partition maintenance (integration tier) | `pytest tests/test_partition_maintenance.py -q` | red 5 failed → green 5 passed; live dev-DB probe: row dated 2031-06 routed to audit_log_2031_06 not DEFAULT |
| 2026-12-03 | P8-01 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 665 passed; RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P8-02 users.updated_at trigger (integration tier) | `pytest tests/test_user_updated_at.py -q` | red 3 failed/1 vacuous-pass → green 4 passed; live dev-DB: no-op UPDATE on demo-admin bumped updated_at to now |
| 2026-12-03 | P8-02 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 669 passed; RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P8-03 connect-time SSRF gate (unit tier) | `pytest tests/test_ssrf_connect_time.py -q` | red 7 failed → green 7 passed; live in-api: attack.mitre.org 1.5MB via pinned transport, metadata veto |
| 2026-12-03 | P8-03 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 676 passed (all connector fixture suites unaffected); RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P8-04 refresh RL trusted-proxy XFF (integration tier) | `pytest tests/test_auth.py -k "xff or rl_key"` | red 2 failed/2 pins pass → green 4 passed |
| 2026-12-03 | P8-04 full regression + gates | `pytest -q`; ruff check app scripts tests; mypy app; bandit | backend 680 passed; RUFF/MYPY/BANDIT:0 echoed |
| 2026-12-03 | P8-05 no-committed-secrets scan + seeder behaviour | `pytest tests/test_no_committed_secrets.py tests/test_seed_demo.py -q` | red: scan found 6 offenders, 2 seeder tests failed → green after doc close-out (scan's last offender was KI-010 entry itself) |
| 2026-12-03 | P8-05 e2e live with per-run random password | `npm --prefix frontend run test:e2e` | Playwright smoke 4/4 (global-setup generated pw, force-set applied) |
| 2026-12-03 | P8-05 full regression + gates | `pytest -q`; ruff; mypy; tsc --noEmit | backend 682 passed; RUFF/MYPY/TSC:0 echoed |
| 2026-12-03 | P8-06 refresh network resilience (unit tier, Vitest+msw) | `vitest run tests/apiClient.test.ts` | red: 2 failed / 9 passed → green: 11 passed |
| 2026-12-03 | P8-06 full frontend regression + typecheck | `vitest run`; `tsc --noEmit -p tsconfig.json` | 17 files / 83 tests passed; TSC:0 echoed |
| 2026-12-03 | P8-07 queued trigger + real-worker e2e (integration tier) | `pytest tests/test_runs_api.py -q` | red: 5 failed/6 pins pass → green: 12 passed (incl. in-process arq worker success+failure, concurrency race) |
| 2026-12-03 | P8-07 live stack queued-execution probe | curl trigger ×2 + direct-row dedup probe | 202/queued → worker recorded failed w/ bounded SsrfError (host DNS down, KI-017 recurrence); injected active row → 409 |
| 2026-12-03 | P8-07 full regression + gates + e2e | `pytest -q`; ruff; mypy; bandit; Playwright | backend 684 passed, 3 skipped; RUFF/MYPY/BANDIT:0 echoed; smoke 4/4 |
| 2026-12-14 | P8-09 coverage greenlet experiment (isolated stack threatactors-p809, ports 15433/16380) | before/after: `pytest tests/test_entity_merges.py tests/test_actors_api.py -m integration --cov=app --cov-report=json`; unit tier; `coverage combine`+`json`+`check_coverage.py` | entity_merge_service 46.90%→92.04% (missing 60→9 lines; direct-call ref 96.46%; combined full-suite 98.23%); actor_service control 86.73%→95.58% — KI-015's "unaffected" claim corrected; unit 98 passed; full integration 586 passed + 3 environmental drill failures (stash-control proven pre-existing under foreign project name); gate PASS overall 96.28 / services 98.25; KEEP committed d0b5ee9; orchestrator re-ran unit tier green (exit 0) + `coverage debug config` confirms greenlet discovery |
| 2026-12-14 | P8-08 sidecar drill red→green (dev stack + threatactors-test for integration tier) | red: `pytest tests/test_backup_sidecar.py -q` ×2 rounds (as-committed 9737908, then post-harness-fix vs old scripts); green: same; regression: unit + integration tiers; gates: ruff/mypy/bandit; live: RUN_ONCE on dev stack | red 5 failed in 907s/908s (180s subprocess timeout ×5 — RUN_ONCE ignored; round-2 harness proves env overrides reach the container, isolating green to the implementation); green 5 passed in 15.8s; regression 692 passed (98 unit + 594 integration, exit 0); RUFF/MYPY/BANDIT:0; sh -n clean both scripts; orchestrator independent re-runs: sidecar 5 passed + unit 98 passed + ruff clean (all exit 0), live demo capture 522633B → sha256 sidecar → checksum OK → restore into p808_orch_demo → platform proof passed → status file {"ok": true} |
| 2026-12-14 | P8-08 QA-13 remediation (9 findings, 5 commits 7c513ce..d9def1a; TDD order intact: test commits precede fixes) | red: F-02a/b + F-03a/b + F-04 + F-06 reproductions against pre-fix scripts; F-01 mutation verify; green: sidecar suite + unit + gates | F-02 red destroyed precious DBs (the evidence), fix = marker identity guard — both variants refused + untouched incl. EXIT-trap path; F-03 red: KEEP=-1/abc deleted fresh dump, fix = never-prune+warn + captured-gating; F-01 mutant now FAILS hardened test (teeth restored); suite 5→12 tests; sidecar 12 passed exit 0; unit 98 passed exit 0; RUFF/MYPY/BANDIT:0; busybox traps found: [:print:] outputs nothing (F-04 fix probed), $$=PID 1 inert (F-07 → mktemp, two same-second concurrent captures proven distinct) |
| 2026-12-14 | P8-08 QA scoped re-review (f3fbc96) + PM acceptance (cec8c0f) | reviewer reproduced all 3 Major proofs against fixed code + gates: ruff/mypy/bandit 0, unit 98, sidecar 12, hook states | ALL 9 findings CLOSED; 4 implementer design deviations verified justified; F-10 filed Minor non-blocking (leading-zero KEEP: octal misparse / prune-subshell abort — safe direction, recorded KI-021); PM independently re-ran sidecar suite (12 passed exit 0) + verified commit chain/TDD order/criteria spot-checks → ACCEPT, task DONE |
| 2026-12-14 | FINAL acceptance — full `make ci` chain post-Phase 8 | lint → typecheck → unit → worker-smoke → alembic-fresh → integration → authz-matrix → security → coverage-gate → ci-down | **MAKE_CI_EXIT:0 "all gates green"** — unit 98 passed; worker OK (noop_ping, run_collection — P8-07 queued execution registered); alembic-fresh 11 passed; integration **601 passed** (incl. the 12-test sidecar suite on the ephemeral test stack — its first post-remediation run on that path); authz matrix 319 passed; frontend vitest 83 passed (17 files); coverage gate PASS — backend overall 96.28 (floor 75) / services 98.25 (85) / connectors 94.23 (85) / frontend_logic 96.12 (80); bandit clean (pre-existing nosec notes only); test stack torn down cleanly |

## History
- 2026-12-01 File created.
