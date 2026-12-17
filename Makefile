# Threat Actor Analysis Platform — task entrypoints (P1-07).
# `make ci` reproduces every CI gate locally, in the same blocking order as
# .github/workflows/ci.yml. Prerequisites: docker, uv, node 22+, gitleaks on PATH.

COMPOSE      := docker compose -f docker-compose.yml
COMPOSE_TEST := docker compose -f docker-compose.yml -f docker-compose.test.yml
PY           := $(CURDIR)/backend/.venv/bin/python
TEST_PG_PORT   ?= $(shell grep -E '^POSTGRES_TEST_PORT=' .env 2>/dev/null | cut -d= -f2 || true)
TEST_REDIS_PORT ?= $(shell grep -E '^REDIS_TEST_PORT=' .env 2>/dev/null | cut -d= -f2 || true)
TEST_PG_PORT   := $(or $(TEST_PG_PORT),15432)
TEST_REDIS_PORT := $(or $(TEST_REDIS_PORT),16379)

.DEFAULT_GOAL := help
.PHONY: help api worker frontend migrate seed-demo prod-up prod-down proxy-smoke ops-status lint typecheck test test-unit test-integration \
        authz-matrix alembic-fresh worker-smoke security coverage-gate ci ci-down clean-cov help

help: ## List targets
	@grep -E '^[a-zA-Z-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  %-18s %s\n", $$1, $$2}'

# --- run ---------------------------------------------------------------------

api: ## Start API via compose (dev stack)
	$(COMPOSE) up -d --build api

worker: ## Start arq worker via compose (dev stack)
	$(COMPOSE) up -d --build worker

frontend: ## Start Vite dev server
	npm --prefix frontend run dev

migrate: ## Apply migrations to the dev-stack Postgres (P9-03: owner-side role bootstrap, then alembic as cti_migrate)
	# Stage 1 — idempotent least-privilege role bootstrap as the OWNER (roles are
	# cluster-level; grants/ownership are per-database). Stage 2 — alembic as cti_migrate
	# (owns alembic DDL, ADR-028 decision 6). --build: migration code must never be stale
	# (P7-04 lesson: make migrate broke silently when the image lagged the repo).
	cd backend && $(PY) scripts/bootstrap_db_roles.py
	$(COMPOSE) run --rm --build migrate

seed-demo: ## Seed fictional demo data into the dev-stack DB (refuses ENVIRONMENT=production)
	DEMO_PASSWORD="$${DEMO_PASSWORD:-$$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')}"; \
	echo "demo password (one-time, not stored anywhere): $$DEMO_PASSWORD" >&2; \
	export DEMO_PASSWORD; $(COMPOSE) exec -T -e DEMO_PASSWORD api python scripts/seed_demo.py

# --- production overlay (P9-02 / ADR-028) ---------------------------------------

prod-up: ## Start the production TLS edge (base + prod overlay; deploy-time inputs live in .env)
	$(COMPOSE) -f docker-compose.prod.yml up -d --wait

prod-down: ## Stop the production overlay (NEVER add -v on a prod host — ACME/CA state lives in named volumes)
	$(COMPOSE) -f docker-compose.prod.yml down

proxy-smoke: ## Verify the TLS edge (redirect, TLS+headers, public-ports-only, KI-007 keying)
	scripts/proxy-smoke.sh

ops-status: ## One-command ops summary (drill/copy status, ingest, disk, cert, worker heartbeat, healthz)
	scripts/ops-status.sh

# --- gates (order mirrors ci.yml; each blocks on failure) ---------------------

lint: ## ruff (backend incl. tests/scripts) + oxlint (frontend)
	# --no-cache: 2026-12-14 incident — a stale .ruff_cache returned clean results for two
	# files whose I001 violations were real (CI lint was correctly red for 11 days while
	# local make lint passed). Gate truth must not depend on cache state; CI runners are
	# cache-free by construction, so local and CI now analyze identically.
	cd backend && .venv/bin/ruff check --no-cache app scripts tests
	npm --prefix frontend run lint

typecheck: ## mypy --strict (app) + tsc -b (frontend, via build typecheck)
	cd backend && .venv/bin/mypy
	cd frontend && npx tsc -b

test-unit: ## Backend unit tier — no services required
	cd backend && COVERAGE_FILE=.coverage.unit $(PY) -m pytest -q -m "not integration" \
		--cov=app --cov-report=

worker-smoke: ## arq worker settings import + registered-jobs smoke
	cd backend && DATABASE_URL=postgresql+asyncpg://smoke:smoke@127.0.0.1:59999/smoke REDIS_URL=redis://127.0.0.1:59999/0 JWT_SECRET=$(shell python3 -c "print('s'*64)") .venv/bin/python -c "from app.workers.settings import WorkerSettings; assert WorkerSettings.functions, 'no jobs registered'; print('arq worker OK:', [f.__name__ for f in WorkerSettings.functions])"

alembic-fresh: ## Fresh-DB migration gate on the ephemeral test stack (upgrade head + current==head)
	$(COMPOSE_TEST) up -d --wait postgres redis
	cd backend && POSTGRES_PORT=$(TEST_PG_PORT) REDIS_PORT=$(TEST_REDIS_PORT) \
		$(PY) -m pytest -q tests/test_migrations.py

test-integration: ## Integration tier vs ephemeral compose test stack (coverage recorded)
	$(COMPOSE_TEST) up -d --wait postgres redis
	cd backend && POSTGRES_PORT=$(TEST_PG_PORT) REDIS_PORT=$(TEST_REDIS_PORT) \
		COVERAGE_FILE=.coverage.integration $(PY) -m pytest -q -m integration \
		--cov=app --cov-report=

authz-matrix: ## Blocking gate: generated role×endpoint authz matrix suite
	$(COMPOSE_TEST) up -d --wait postgres redis
	cd backend && POSTGRES_PORT=$(TEST_PG_PORT) REDIS_PORT=$(TEST_REDIS_PORT) \
		$(PY) -m pytest -q tests/test_authz.py

security: ## bandit + pip-audit (from uv.lock) + npm audit + gitleaks worktree scan
	cd backend && .venv/bin/bandit -c pyproject.toml -r app -q
	# audits the locked venv directly — avoids re-resolving (uv's redis override, ADR-012, breaks pip's resolver)
	cd backend && .venv/bin/pip-audit --skip-editable
	npm --prefix frontend audit --audit-level=high
	command -v gitleaks >/dev/null || { echo "gitleaks not on PATH — install (brew install gitleaks); gate is blocking"; exit 1; }
	gitleaks detect --source . --redact

coverage-gate: ## Combine backend tiers + frontend summary, enforce floors/regression
	cd backend && COVERAGE_FILE=.coverage $(PY) -m coverage combine \
		.coverage.unit .coverage.integration && $(PY) -m coverage json -o coverage.json
	npm --prefix frontend run test:cov
	backend/.venv/bin/python backend/scripts/check_coverage.py \
		--backend-json backend/coverage.json \
		--frontend-summary frontend/coverage/coverage-summary.json \
		$(shell [ -f .coverage-baseline.json ] && echo "--baseline .coverage-baseline.json" || echo "")

# --- composite ----------------------------------------------------------------

test: test-unit test-integration ## Full local suite (needs dev or test stack)

ci: lint typecheck test-unit worker-smoke alembic-fresh test-integration authz-matrix security coverage-gate ci-down ## Run every CI gate in blocking order
	@echo "make ci: all gates green"

ci-down: ## Tear down the ephemeral test stack (tmpfs — nothing persists)
	$(COMPOSE_TEST) down -v --remove-orphans

clean-cov: ## Remove coverage artifacts
	rm -f backend/.coverage* backend/coverage.json && rm -rf frontend/coverage
