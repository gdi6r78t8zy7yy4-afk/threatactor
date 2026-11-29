---
name: Testing & Verification
description: TDD enforcement — red/green/refactor discipline, test pyramid per stack, connector fixture testing, evidence requirements for any "tests pass" claim. Use for every code task and every review.
---

# Testing & Verification

## Red → green → refactor (binding commit order)
1. `[test]` commit adds failing tests proving the intended behaviour fails now (show the failure output in your report — a test that passes immediately proves nothing).
2. `[feat]` commit implements until green. 3. Optional `[refactor]` with suite green throughout.
Exempt only: pure docs/config. Never delete, skip or weaken an existing test to go green — fix code or escalate the conflict.

## What each layer must cover
- **Backend unit:** services + domain logic incl. error paths and boundary values; correlation rules include negative tests (weak signal ⇒ no link created).
- **API integration:** httpx against real app + Postgres: happy path, validation rejection, authz denial per role, conflict/not-found, pagination boundaries.
- **DB/migrations:** fresh `alembic upgrade head` on empty DB; data-preserving migrations tested with seeded rows.
- **Connectors:** recorded-fixture tests (real payload shapes, credentials scrubbed) for parse/normalise/dedup + retry/backoff + partial failure; one live smoke per source when reachable — otherwise task marked BLOCKED, not DONE.
- **Frontend:** Vitest+RTL for hooks/components incl. loading/error/empty and permission-denied states; Playwright smoke flows per phase (login → key view renders real data).
- **Security:** bandit + ruff + pip-audit / eslint + tsc clean; authz bypass probes on new endpoints; SSRF guard tests for connectors.

## Evidence contract (what "done" requires in your report)
Exact commands run + result counts from *your own execution* (e.g. `pytest -q` → "42 passed"), lint/typecheck status, and the red-phase failure evidence for TDD tasks. Reviewers re-run at least one suite themselves — unverifiable claims are treated as false.

## Regression duty
Before REVIEW: run the full affected stack's suite, not just new tests. Record notable runs in `docs/TEST_RESULTS.md`. Flaky test found ⇒ file it in `docs/KNOWN_ISSUES.md` immediately; do not retry-until-green silently.
