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

## History
- 2026-12-01 File created.
