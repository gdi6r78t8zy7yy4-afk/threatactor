# Task Register

Statuses: BACKLOG · READY · IN_PROGRESS · REVIEW · TESTING · BLOCKED · DONE.
Only product-manager sets DONE (after verifying tests + acceptance criteria). Orchestrator appends
a dated line to `History` on every transition. Keep one row per task; IDs are permanent.

| ID | Title | Priority | Agent | Depends on | Acceptance criteria (summary) | Impl | Test | Review | Status |
|---|---|---|---|---|---|---|---|---|---|
| P0-01 | Project skeleton + git init | P0 | orchestrator | — | repo, .gitignore, dirs exist | DONE | n/a (docs/config) | n/a | DONE |
| P0-02 | AGENTS.md project instructions | P0 | orchestrator | P0-01 | policy/TDD/gates documented | DONE | n/a | pending PM spot-check | IN_PROGRESS |
| P0-03 | Core docs set (assessment/arch/std/ADR/roadmap/tasks) | P0 | orchestrator | P0-02 | all six files, content-complete | DONE | n/a | pending PM spot-check | IN_PROGRESS |
| P0-04 | 10 OpenCode agents with V2 frontmatter | P0 | orchestrator | P0-02 | meaningful bodies; no model overrides; discoverable | IN_PROGRESS | — | — | IN_PROGRESS |
| P0-05 | 14 skills with enforceable checklists | P0 | orchestrator | P0-02 | meaningful SKILL.md each; discoverable | BACKLOG | — | — | BACKLOG |
| P0-06 | Discoverability verification (CLI) | P0 | orchestrator | P0-04,P0-05 | all 10 agents + 14 skills listed by OpenCode | BACKLOG | — | — | BACKLOG |
| P0-07 | CTI Analyst review of analytical requirements | P1 | cti-analyst | P0-03 | findings recorded; gaps addressed in docs | BACKLOG | — | — | BACKLOG |
| P0-08 | Threat Modeller review of analytical requirements | P1 | threat-modeller | P0-07 | findings recorded; gaps addressed | BACKLOG | — | — | BACKLOG |
| P0-09 | Backend engineer architecture review | P1 | backend-engineer | P0-03 | findings consolidated to ARCHITECTURE/ADR | BACKLOG | — | — | BACKLOG |
| P0-10 | Frontend engineer architecture review | P1 | frontend-engineer | P0-09 | as above | BACKLOG | — | — | BACKLOG |
| P0-11 | Data engineer data-model review | P1 | data-engineer | P0-10 | as above | BACKLOG | — | — | BACKLOG |
| P0-12 | QA/Security architecture + quality-gate review | P1 | qa-security-engineer | P0-11 | findings consolidated; gates adjusted | BACKLOG | — | — | BACKLOG |
| P0-13 | Consolidate reviews → roadmap v1.0 Accepted | P0 | orchestrator+PM | P0-07..P0-12 | ROADMAP marked Accepted; ADRs added as needed | BACKLOG | — | — | BACKLOG |
| P1-01 | Backend scaffold (FastAPI, config, health) | P0 | backend-engineer | P0-13 | uvicorn serves /healthz+/readyz; tests green | BACKLOG | — | — | BACKLOG |
| P1-02 | Docker Compose infra (postgres, redis, api, worker) | P0 | infrastructure-engineer | P1-01 | `docker compose up` healthy; volumes persist | BACKLOG | — | — | BACKLOG |
| P1-03 | DB baseline + Alembic migration workflow | P0 | data-engineer | P1-02 | fresh migrate works; CI applies migrations | BACKLOG | — | — | BACKLOG |
| P1-04 | Auth: register/login/refresh, argon2, rate limit | P0 | backend-engineer | P1-03 | auth tests incl. brute-force throttle green | BACKLOG | — | — | BACKLOG |
| P1-05 | RBAC roles + audit log middleware | P0 | backend-engineer | P1-04 | role-denial matrix tests; mutations audited | BACKLOG | — | — | BACKLOG |
| P1-06 | Frontend scaffold (Vite/TS/Tailwind/query/auth shell) | P0 | frontend-engineer | P1-04 | login → authenticated shell vs real API | BACKLOG | — | — | BACKLOG |
| P1-07 | CI pipeline + Makefile | P0 | infrastructure-engineer | P1-01..P1-06 | lint/type/tests/security scans gate PRs | BACKLOG | — | — | BACKLOG |

Phase 2+ tasks are decomposed into this register at phase start (PM writes criteria).

## History

- 2026-11-29 P0-01 DONE (orchestrator, docs/config exempt from TDD gate).
- 2026-11-29 P0-02/P0-03 implementation complete; PM spot-check scheduled with P0-13.
