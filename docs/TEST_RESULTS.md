# Test Results

Notable full-suite runs. Evidence contract per TEST_STRATEGY.md — commands from own execution.

| Date | Scope | Command | Result |
|---|---|---|---|
| 2026-12-01 | P1-03 red phase | `pytest tests/test_migrations.py -q` | 9 failed / 2 vacuous-green (pre-schema) — commit 1c0b451 |
| 2026-12-01 | P1-03 green + regression | `pytest -q`; ruff; mypy --strict app; bandit | 47 passed; clean; clean; exit 0 — commit c0296fc |
| 2026-12-01 | P1-02 infra smoke (orchestrator re-run) | `bash scripts/compose-smoke.sh` | 7/7 PASS, stack healthy |

## History
- 2026-12-01 File created.
