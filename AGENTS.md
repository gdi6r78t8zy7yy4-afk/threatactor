# Threat Actor Analysis Platform — Project Instructions

Cyber Threat Intelligence (CTI) platform for investigating, correlating, assessing and
monitoring threat actors using established intelligence methodologies (MITRE ATT&CK,
Diamond Model, Cyber Kill Chain, ACH, intelligence cycle).

Read this file before doing any work in this repository. All agents follow it.

## 1. Execution policy (non-negotiable)

- **Subagents enabled — SEQUENTIAL by default (user directives 2026-12-14 + 2026-12-16, see
  ADR-027).** Role agents under `.opencode/agents/` may be dispatched for implementation,
  QA/security review and PM acceptance; QA/PM reviews are genuinely independent (a reviewer must
  never review the code its own session produced). DISPATCH CONSTRAINT (2026-12-16): keep
  concurrent LLM sessions minimal — each context switch on the local model is expensive, so run
  ONE subagent at a time by default (implement → QA → PM acceptance → next task), and batch the
  short QA/PM gate sessions per wave rather than per task where tasks are independent. Parallel
  dispatch only with explicit user approval, or to let already-in-flight sessions finish without
  wasting their work. Skills are loaded into the primary session and applied directly. Tasks
  completed under older models remain recorded honestly (self-reviewed where applicable); new
  work records who did what.
- **One tool call per message, always.** Never batch parallel tool calls — concurrent dispatch
  has been observed as concurrent LM Studio load. Sequential single calls only (this includes
  subagent dispatch). Consolidate deterministic work into one larger shell command rather than
  several small ones.
- **Context discipline (local model).** Load only the skills relevant to the current task; keep
  file reads scoped with offset/limit or grep; produce concise outputs. On any LLM failure: stop,
  schedule a +15-minute automation timer, continue autonomously when it fires with reduced context.
- **Never set `model:` in agent files or override LM Studio configuration.**

## 2. Test-driven development (non-negotiable)

Every code task follows red → green → refactor:

1. Record acceptance criteria in `docs/TASKS.md`.
2. Write failing tests FIRST and commit them (pytest / Vitest + RTL / Playwright).
3. Implement the minimal correct code to pass.
4. Refactor with the suite green.
5. Run full regression before review.

No production code may be committed without a preceding failing-test commit for the same
behaviour. Pure docs/config changes are exempt. Never skip, weaken or fake tests to make
a pipeline pass. A test reported as passing must have actually been executed — include
the command and output summary in your report.

## 3. Quality gates

Task pipeline:

```
PM writes acceptance criteria (READY) → specialist implements TDD → orchestrator integrates & runs tests
→ QA/Security review → Product Manager acceptance review → DONE
```

- Only the **product-manager** agent may mark a task DONE, and only after verifying
  implementation + test evidence against acceptance criteria.
- The **qa-security-engineer** independently challenges quality; it never reviews its own
  implementation work.
- Orchestrator owns final integration decisions and must not blindly accept subagent
  claims — verify files, run tests, read diffs.

## 4. Definition of Done (feature)

Requirements implemented · code integrated · unit + integration tests pass · regression
green · security implications assessed · QA review complete · PM acceptance recorded ·
docs updated. Phase completion additionally needs: working app, no open critical defects,
test report (`docs/TEST_RESULTS.md`), updated roadmap and a handover note.

## 5. Analytical integrity rules (apply to code AND analysis)

1. Never auto-attribute actors from shared IPs, malware or techniques alone.
2. Every assessment carries: score, rationale, evidence refs, confidence, date, author, review date.
3. Distinguish observed vs inferred behaviour; facts vs source claims vs assessments vs hypotheses.
4. Preserve provenance: every ingested record keeps its source and collection timestamp.
5. Respect TLP markings on imported intelligence; never redistribute restricted data automatically.
6. Correlations must expose their evidence so analysts can inspect *why* a link exists.

## 6. Security rules

- No secrets in code, logs, frontend or reports. `.env` is gitignored; use `.env.example`.
- Parameterised queries only (SQLAlchemy ORM/Core). Validate all input at API boundary (Pydantic).
- RBAC enforced server-side on every endpoint; audit-log state-changing actions.
- Rate-limit auth endpoints; secure session/cookie flags; strict CORS allow-list.
- Run ruff + bandit + dependency scan before declaring any backend work done.

## 7. Layout & commands (as they come online)

```text
backend/          FastAPI app, SQLAlchemy models, Alembic migrations, connectors/
frontend/         React + TypeScript + Vite SPA
docs/             assessment, architecture, roadmap, standards, decisions, tasks, tests
.opencode/        agents/ and skills/ for this project only
docker-compose.yml  postgres, redis, api, worker (Phase 1+)
```

Commands will be documented in `Makefile` targets as phases land. Until then see
`docs/DEVELOPMENT_STANDARDS.md`.

## 8. Documentation duties

After every significant task: update `docs/TASKS.md`, relevant docs under `docs/`, and add
an ADR to `docs/DECISIONS.md` for any architectural choice. Record incomplete work in
`docs/KNOWN_ISSUES.md` — never describe unfinished work as complete.
