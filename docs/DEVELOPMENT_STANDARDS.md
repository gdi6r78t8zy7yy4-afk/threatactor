# Development Standards

Binding for all agents and human contributors. Enforced by QA review, PM acceptance and CI.

## 1. TDD workflow (mandatory)

Red → green → refactor, in that commit order:

1. Task has acceptance criteria in `docs/TASKS.md` before code starts.
2. First commit of a code task adds **failing tests** for the behaviour (`[test] …`).
3. Second commit implements until green (`[feat] …`). Refactor commits `[refactor] …`.
4. Full regression suite runs green before a task enters REVIEW.

Exempt: docs, config-only changes, migrations with no logic. Never delete/skip/relax an
existing test to make CI pass — fix the code or raise the conflict to the orchestrator.
Reports must include the actual command run and result summary (counts), not "tests pass".

## 2. Backend standards (Python)

- Python ≥3.13 pinned in `pyproject.toml`; deps version-pinned; venv per repo (`backend/.venv`).
- FastAPI with explicit Pydantic schemas for every request/response — no raw dicts across the boundary.
- SQLAlchemy 2.x async ORM; Alembic migrations for **every** schema change, autogenerate reviewed manually.
- `ruff` (lint+format) and `mypy --strict` on app code; `bandit` security scan; `pip-audit` deps. All clean before REVIEW.
- Type hints everywhere public; no bare `except:`; raise typed domain errors, mapped to HTTP at API layer.
- Time: UTC only in storage (`timestamptz`); ISO-8601 in APIs.
- Every externally-sourced table carries provenance columns (see ARCHITECTURE §4).

## 3. Frontend standards (TypeScript/React)

- `strict: true`; ESLint + Prettier clean; no `any` without a one-line justification comment.
- Server state only via TanStack Query hooks; Zustand for UI-only state. No ad-hoc fetch in components.
- Shared design tokens (Tailwind config) for severity/confidence colours — never inline hex in features.
- Every async view implements loading, error and empty states. Charts must convey intelligence (no decoration).
- Vitest + RTL unit tests for logic/components touched by a task; Playwright smoke per phase.

## 4. API conventions

- Base `/api/v1`; plural resources; cursor pagination (`limit`/`cursor`); consistent error envelope
  `{error: {code, message, details?}}`.
- Auth via JWT (access+refresh); RBAC dependency on every route; mutations audited.
- Idempotent ingestion upserts; long-running operations return job handles, not blocking calls.

## 5. Git & commits

Conventional-style prefixes: `[test]`, `[feat]`, `[fix]`, `[refactor]`, `[docs]`, `[infra]`, `[chore]`.
Small commits per task; never `git add .` blindly — stage explicit paths. Never commit secrets,
recorded external payloads containing credentials, or generated data volumes.

## 6. Review standards

QA/Security review checklist (see code-review skill): architecture fit · correctness vs acceptance
criteria · error handling · security (authz on every route, injection, XSS, SSRF in connectors,
secrets) · performance (N+1s, unbounded queries) · test quality (tests assert behaviour, not mocks)
· docs updated. Findings graded **Critical / Major / Minor**; Critical & Major block DONE.

Product Manager acceptance: functional completeness vs acceptance criteria, evidence tests ran and
passed, UX/analytical sanity, register updated. PM alone sets DONE; rejections return with concrete
findings.

## 7. Documentation duties

Task status + notes in `docs/TASKS.md` after every task · ADR per architectural decision in
`docs/DECISIONS.md` · defects/gaps in `docs/KNOWN_ISSUES.md` · test runs summarised in
`docs/TEST_RESULTS.md`. Unfinished work is recorded as unfinished.

## 8. Security coding rules (summary of secure-development skill)

Parameterised queries only · validate all input at boundaries · output-encode analyst free-text in
frontend (React escaping + sanitise rich text) · connectors treat fetched data as hostile (size caps,
URL allow-lists, no eval/deserialisation of untrusted formats beyond spec parsers) · least privilege DB
roles per service · audit-log auth events and mutations · TLP markings preserved through pipelines.
