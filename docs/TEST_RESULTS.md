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

## History
- 2026-12-01 File created.
