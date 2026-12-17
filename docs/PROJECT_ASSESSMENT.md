# Project Assessment

Date: 2026-11-29 · Assessor: Orchestrator (Phase 0)

> **Point-in-time note (2026-12-17):** this is the Phase 0 assessment of the (then empty)
> repository, kept as a historical record. Current state lives in `docs/ROADMAP.md`,
> `docs/TASKS.md` and `docs/HANDOVER.md`.

## 1. Nature of engagement

Greenfield build. The project directory `threatactors/` was empty at assessment time; no
existing application, architecture or user work to preserve. This is a new standalone git
repository (`main` branch initialised 2026-11-29).

## 2. Host environment (verified)

| Component | Version / state | Impact |
|---|---|---|
| Platform | macOS (darwin), Apple Silicon assumed | Docker Desktop required for infra |
| Docker | 29.9.2, Compose v5.6.1 ✓ | Postgres/Redis via containers — no local PG binaries exist |
| Python | 3.15.2 system, no `uv` | Use project venv; pin interpreter in tooling config |
| Node / npm | 24.21.0 / 11.19.0 ✓ | Vite + React + TS unaffected |
| OpenCode | v2.4.2 | Agents: `.opencode/agents/*.md` · Skills: `.opencode/skills/<id>/SKILL.md` (V2 frontmatter) |
| Model runtime | LM Studio, Qwen3 Next Flash (session-inherited) | Small local model → strict sequential subagents, small focused prompts, bounded `steps` on reviewer agents |

## 3. Existing OpenCode configuration

- Global config `~/.config/opencode/opencode.json` and global Berget-branded agents
  (`app`, `backend`, `devops`, `frontend`, `fullstack`) exist at user level.
- **Decision:** all new agents/skills are project-scoped under this repo's `.opencode/`.
  Global config is not modified; other workspace projects are untouched.

## 4. Workspace context

`/Users/carl/Documents/workspace` contains unrelated sibling projects (NetScope, energy,
Harpoon-Reimagined, SOC-Cockpit, …). None share code with this platform. No reusable
internal components identified; external intelligence sources supply domain data instead.

## 5. Security baseline found

None applicable (empty repo). Security controls are therefore built in from Phase 1 per
`docs/DEVELOPMENT_STANDARDS.md` §Security rather than retrofitted.

## 6. Risks identified at assessment

| Risk | Severity | Mitigation |
|---|---|---|
| Small local model degrades on long contexts / many sessions | High | One subagent at a time; tight briefs pointing to files, not pasted docs; orchestrator does integration directly |
| External API availability/rate limits during ingestion dev | Medium | Connector framework with retry/backoff + mocked-response tests; app must run fully offline against cached data |
| Scope size (7 phases) vs single-threaded execution | High | Strict MVP ordering per roadmap; honest `KNOWN_ISSUES.md`; no fake completeness claims |
| Python 3.15 ecosystem maturity | Low-Med | Pin dependency versions in Phase 1; fall back to 3.12/3.13 via Docker image if a library blocks |

## 7. Conclusion

Proceed with the architecture baseline in `docs/ARCHITECTURE.md` and phased plan in
`docs/ROADMAP.md`. No external credentials are required for Phases 0–5 (all Priority-1
sources are public, key-free endpoints). MISP/TAXII integration will need user-supplied
instance details when reached.
