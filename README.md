# Threat Actor Analysis Platform

A Cyber Threat Intelligence (CTI) platform for investigating, correlating and assessing
threat actors using established analytical methodologies: MITRE ATT&CK, Diamond Model,
Cyber Kill Chain, Analysis of Competing Hypotheses and the intelligence cycle.

**Status:** Phase 0 — development organisation established. See `docs/ROADMAP.md`.

## Stack (planned)

React + TypeScript + Vite · FastAPI + SQLAlchemy + Alembic · PostgreSQL (+JSONB, FTS) ·
Redis workers · Docker Compose.

## Key documents

| File | Purpose |
|---|---|
| `AGENTS.md` | Project-wide agent instructions and execution policy |
| `docs/PROJECT_ASSESSMENT.md` | Environment & repository assessment |
| `docs/ARCHITECTURE.md` | System architecture |
| `docs/ROADMAP.md` | Phased delivery plan |
| `docs/DEVELOPMENT_STANDARDS.md` | TDD, style, API and review standards |
| `docs/DECISIONS.md` | Architecture decision records (ADRs) |
| `docs/TASKS.md` | Task register with status workflow |
