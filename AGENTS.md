# Threat Actor Analysis Platform — Project Instructions

Cyber Threat Intelligence (CTI) platform for investigating, correlating, assessing and
monitoring threat actors using established intelligence methodologies (MITRE ATT&CK,
Diamond Model, Cyber Kill Chain, ACH, intelligence cycle).

Read this file before doing any work in this repository. All agents follow it.

## 1. Execution policy (non-negotiable)

- **ONE subagent at a time.** The local LM Studio model cannot handle concurrent agent
  sessions. Never launch two subagents simultaneously, even for independent tasks.
- Sequence: delegate one task → wait for the idle report → inspect the actual diff and
  test output yourself → integrate → only then start the next subagent.
- **HARD GUARDRAIL — exactly one LLM session at any instant, enforced by EVERY agent.** After
  launching a subagent, the parent ends its turn immediately. Zero tool calls of any kind (no
  sleeps, no polls, no placeholder questions, no status pings) until its idle report arrives —
  every orchestrator generation is itself an LM Studio request and two concurrent sessions fail
  the model server. Subagents inherit this rule absolutely: no agent may spawn or run more than
  one LLM session at a time; delegation, if ever permitted, is strictly sequential (launch →
  wait for completion → integrate → next).
- **On any LLM failure** (context exceeded, 500s, stream errors): stop all work; schedule a
  one-shot automation timer +15 minutes; when it fires, **continue autonomously without asking
  permission**, retrying with a reduced-context brief (exact sections to read, output capped
  ~80 lines). If it fails again: another 15-minute backoff. Never hammer-retry immediately.
- Subagents inherit the session model. **Never set `model:` in agent files or override
  the LM Studio configuration.**
- Keep subagent prompts small, focused and self-contained. Do not paste whole documents
  into a brief; point to file paths instead.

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
