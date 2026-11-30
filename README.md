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

## Local development (Phase 1)

```bash
cp .env.example .env        # then set real secrets: openssl rand -hex 32
docker compose up -d --wait # postgres, redis, api (:8000), arq worker — all on 127.0.0.1 only
./scripts/compose-smoke.sh  # healthchecks + /readyz + queue round-trip verification

# Integration tier (ephemeral tmpfs data, ENVIRONMENT=test, ports 15432/16379/8001):
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --wait

docker compose down         # keeps named volumes; add -v only when you WANT data loss
```

Backend dev outside Docker: `cd backend && uv sync && DATABASE_URL=... REDIS_URL=... uvicorn app.main:app`
(worker: `arq app.workers.settings.WorkerSettings`). Images are digest-pinned in `docker-compose.yml`;
Python is 3.13 (ADR-010). See `docs/ARCHITECTURE.md` §7 and `.env.example` for the full variable list.
