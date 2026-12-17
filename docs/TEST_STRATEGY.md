# Test Strategy

Status: Accepted (2026-11-30) — Phase 1 entry gate per ROADMAP / R6-QA. Binding for all phases;
changes require orchestrator approval + History line here.

## Principles

1. TDD red→green→refactor per AGENTS.md §2; evidence contract (commands + counts from own execution).
2. Tests assert behaviour, not mock choreography. Mocks only at true external boundaries (HTTP sources, Redis at unit tier).
3. Negative tests are first-class: authz denial, malformed input, weak-signal-must-NOT-link cases.
4. Test data is **fictional** — synthetic actors/orgs/IOCs ("ACME Corp", RFC5737 IPs, example.com domains). Never real victim organisations in fixtures. Recorded external payloads scrubbed of credentials before committing.

## Layers & required coverage

### Backend unit (pytest)
Services + domain logic: happy path, boundary values, error paths. Correlation rules MUST include negative tests
(shared IP alone ⇒ edge ≤ suspected; shared technique alone ⇒ no edge). Entity resolution: deterministic keys dedup
within source; cross-source produces *candidates only* — test asserts no auto-merge of actors ever occurs.

### API integration (httpx AsyncClient + lifespan, real Postgres)
Per endpoint: happy path · validation rejection with field details · **role×endpoint authz matrix** (generated suite:
every route × admin/analyst/reader/unauth ⇒ expected allow/deny; new routes auto-appear via OpenAPI scan — CI fails on unlisted route) · conflict/not-found · pagination boundaries.
Auth: login/refresh rotation, reuse-detection revokes family, cookie flags, CSRF header enforcement, rate-limit 429.

### Database & migrations (pytest + alembic)
Fresh `upgrade head` on empty DB; seeded-row upgrade test for every schema change; CHECK constraints tested
(rule-created relationship rows cannot exceed suspected); vocabularies reject invalid enums; merge tombstone reversibility.

### Connectors (recorded fixtures + live smoke)
Parse/normalise/dedup from recorded real-shape payloads · idempotent re-run produces zero duplicates · 429/5xx retry with backoff · partial-failure leaves consistent state + resumable watermark · **SSRF negative fixtures**: private/link-local/metadata-IP targets refused before request · malformed/hostile payloads (oversize, deep decompression, wrong content-type) rejected.
Live smoke per source when reachable; otherwise task BLOCKED — never silently skipped.

### Workers/jobs (arq)
Job idempotency (double-enqueue), bounded retry then dead-letter state, partial-failure recovery, job status API reflects real progress. Redis: test double at unit tier; real Redis service in CI integration tier.

### Frontend (Vitest + RTL / Playwright)
Hooks/components incl. loading/error/empty and permission-denied states · pure-logic modules for chart binning, matrix-cell computation, truncation "showing N of M" logic — fixture-tested without DOM rendering · MSW for API mocks in component tests · axe accessibility checks on graph/matrix routes.
Playwright smoke per phase: login → key view renders real seeded data; graph shows truncation banner when fed capped fixture.

### Security (CI-blocking)
ruff + mypy + bandit + pip-audit · oxlint + tsc + npm audit · secrets scan on diff (gitleaks) · authz matrix suite · SSRF refusal tests · TLP export-boundary suite (Phase 6): report at level X provably excludes higher markings.

## CI gates (blocking)
`make ci` runs, in order: lint → typecheck → unit → worker-smoke → alembic-fresh →
integration (Postgres+Redis services) → authz-matrix → security scans → coverage-gate →
ci-down. Coverage floors:
**services/ and connectors/ ≥ 85%, overall backend ≥ 75%, frontend logic modules ≥ 80%; any regression from prior main = fail** (enforced by `backend/scripts/check_coverage.py`; floors unchanged since P1-07).

## Environments
`docker compose -f docker-compose.yml -f docker-compose.test.yml up` for integration tier; ephemeral DB per CI run; fixtures under `backend/tests/fixtures/` (recorded, scrubbed) and `frontend/src/test/fixtures/`.

## Evidence & reporting
Notable runs summarised in `docs/TEST_RESULTS.md` (date · command · counts · failures). Flaky test found ⇒ file immediately in `docs/KNOWN_ISSUES.md`; no retry-until-green.

## History
- 2026-11-30 Initial version accepted as Phase 1 entry gate (incorporates R3, R4, R5, R6 findings).
- 2026-12-17 Gate list synced with the current `make ci` (worker-smoke, alembic-fresh,
  authz-matrix steps); frontend linter corrected eslint → oxlint; coverage floors verified
  unchanged against `check_coverage.py` (85/75/80). Strategy layers unchanged.
