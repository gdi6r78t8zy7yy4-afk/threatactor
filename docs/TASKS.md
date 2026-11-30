# Task Register

Statuses: BACKLOG · READY · IN_PROGRESS · REVIEW · TESTING · BLOCKED · DONE.
Only product-manager sets DONE (after verifying tests + acceptance criteria). Orchestrator appends
a dated line to `History` on every transition. Keep one row per task; IDs are permanent.

| ID | Title | Priority | Agent | Depends on | Acceptance criteria (summary) | Impl | Test | Review | Status |
|---|---|---|---|---|---|---|---|---|---|
| P0-01 | Project skeleton + git init | P0 | orchestrator | — | repo, .gitignore, dirs exist | DONE | n/a (docs/config) | n/a | DONE |
| P0-02 | AGENTS.md project instructions | P0 | orchestrator | P0-01 | policy/TDD/gates documented | DONE | n/a (docs) | PM accepted 2026-11-30 | DONE |
| P0-03 | Core docs set (assessment/arch/std/ADR/roadmap/tasks) | P0 | orchestrator | P0-02 | all six files, content-complete | DONE | n/a (docs) | PM accepted 2026-11-30 | DONE |
| P0-04 | 10 OpenCode agents with V2 frontmatter | P0 | orchestrator | P0-02 | meaningful bodies; no model overrides; discoverable | DONE | launched live ×6 | PM accepted 2026-11-30 | DONE |
| P0-05 | 14 skills with enforceable checklists | P0 | orchestrator | P0-02 | meaningful SKILL.md each; discoverable | DONE | advertised live by harness | PM accepted 2026-11-30 | DONE |
| P0-06 | Discoverability verification | P0 | orchestrator | P0-04,P0-05 | all 10 agents + 14 skills loadable | DONE | skills auto-advertised; custom agents launched successfully | PM accepted 2026-11-30 | DONE |
| P0-07 | CTI Analyst review of analytical requirements | P1 | cti-analyst | P0-03 | findings recorded; gaps addressed in docs | DONE | 128-line report committed 22488b2 | PM accepted 2026-11-30 | DONE |
| P0-08 | Threat Modeller review of analytical requirements | P1 | threat-modeller | P0-07 | findings recorded; gaps addressed | DONE | 47-line report committed 286083e (after 1 ADR-008 backoff retry) | PM accepted 2026-11-30 | DONE |
| P0-09 | Backend engineer architecture review | P1 | backend-engineer | P0-03 | findings consolidated to ARCHITECTURE/ADR | DONE | 80-line report committed b395ec2 | PM accepted 2026-11-30 | DONE |
| P0-10 | Frontend engineer architecture review | P1 | frontend-engineer | P0-09 | as above | DONE | 71-line report committed 99efaea | PM accepted 2026-11-30 | DONE |
| P0-11 | Data engineer data-model review | P1 | data-engineer | P0-10 | as above | DONE | 56-line report (commit 3a1332f) | PM accepted 2026-11-30 | DONE |
| P0-12 | QA/Security architecture + quality-gate review | P1 | qa-security-engineer | P0-11 | findings consolidated; gates adjusted | DONE | 36-line report (commit 6f60bce) | PM accepted 2026-11-30 | DONE |
| P0-13 | Consolidate reviews → roadmap v1.0 Accepted | P0 | orchestrator+PM | P0-07..P0-12 | ROADMAP marked Accepted; ADRs added as needed | DONE | ARCH v1.0 + ROADMAP v1.0 + ADR-009/010/011 (commit 6f60bce) | PM accepted 2026-11-30 | DONE |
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
- 2026-11-29 P0-04..P0-06 implemented & verified: all 14 skills advertised live by OpenCode on creation; custom agents (cti-analyst, threat-modeller, backend-engineer, frontend-engineer, data-engineer) launched successfully as subagents.
- 2026-11-29/30 P0-07..P0-11 reviews delivered and committed. P0-08 failed once (LM Studio "Context size exceeded") → retried after 15-min backoff per ADR-008, succeeded with reduced-context brief.
- 2026-11-30 Single-session guardrail hardened in AGENTS.md §1 per user directive: strict silence during child sessions (zero tool calls), autonomous continuation after failure timers. PM acceptance session for P0-02..P0-11 scheduled at P0-13 close-out.
- 2026-11-30 P0-12 delivered (REJECT-until-gated verdict; gates folded into ARCHITECTURE §6/§8 and ROADMAP Phase 1 entry gates). P0-13 consolidation complete: ARCHITECTURE v1.0 Accepted, ROADMAP v1.0 Accepted, ADR-009/010/011 added. PM acceptance session launched for all Phase 0 tasks.
- 2026-11-30 PM acceptance review (P0-13 close-out): P0-02..P0-13 all ACCEPTED → DONE. Evidence: 10 agent files verified (mode set, zero `model:` overrides, substantive bodies); 14 skill dirs with name+description frontmatter and enforceable checklists; AGENTS.md §1–§6 complete incl. hard single-session guardrail; six review docs present with line counts matching register (128/47/80/71/56/36); ARCHITECTURE v1.0 Accepted visibly addresses review Criticals ([R1-C1] analyst-gated merges, [R1-C3] AttributionStatement object, relationship review_state + tier ceiling, ProtectedScope entity, ADR-009 auth). Docs-only phase — no tests to run; P0-01..P0-13 Phase 0 closed.
