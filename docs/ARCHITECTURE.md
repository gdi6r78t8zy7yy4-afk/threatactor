# Architecture

Status: **v0.1 draft** — pending engineer/QA reviews (roadmap steps 9–10), then marked Accepted.

## 1. Goals & priorities

Analytical correctness → evidence/provenance → data integrity → security → testability →
maintainability → UX → performance. The system must remain useful with only public,
key-free intelligence sources configured.

## 2. System overview

```text
┌──────────────── React SPA (Vite/TS/Tailwind) ────────────────┐
│ TanStack Query · Zustand · ECharts · React Flow · MapLibre   │
└───────────────▲ REST /api/v1 + WebSocket /ws ────────────────┘
                │
┌───────────────┴──────────── FastAPI (Python) ────────────────┐
│ AuthN/RBAC · Actor/Campaign/Assessment APIs · Graph & search │
│ Report generation · Audit log · Pydantic validation          │
└───────▲──────────────────────────────────────────┬───────────┘
        │ SQLAlchemy (async) + Alembic             │ enqueue jobs
┌───────┴─────────┐                       ┌────────▼───────────┐
│  PostgreSQL 16  │◄── normalise/resolve ──│ Worker pool (Redis │
│  JSONB · FTS    │                        │ queue): connectors,│
│  audit tables   │                        │ correlation, export│
└─────────────────┘                       └────────▲───────────┘
                                     MITRE STIX bundle · CISA KEV/advisories
                                     NVD API · EPSS CSV · MISP REST · TAXII 2.1
```

## 3. Backend structure (`backend/`)

```text
app/
  main.py, config.py (pydantic-settings), deps.py
  api/v1/{auth,actors,campaigns,intelligence,graph,timeline,vulns,reports,admin}.py
  models/          SQLAlchemy ORM (domain tables + evidence + assessments)
  schemas/         Pydantic request/response contracts
  services/        business logic: actor_service, assessment_service, graph_service…
  connectors/      one module per source behind Connector ABC
    base.py        fetch → validate → normalise → upsert; retry/backoff/rate-limit hooks
    mitre_attack.py cisa_kev.py cisa_advisories.py nvd.py epss.py misp.py taxii.py rss.py
  correlation/     entity resolution, relationship discovery (rule-based + explainable)
  workers/         job runner consuming Redis queue
migrations/        Alembic
tests/             pytest; fixtures with recorded/mocked external payloads
```

### Connector contract (every source implements this)

`fetch()` → `validate()` (Pydantic) → `normalise()` to internal model → `upsert()` with
provenance. Cross-cutting: retry w/ exponential backoff + jitter, rate-limit awareness,
per-source run log (`last_success`, error counts, health status). Failures are recoverable:
runs are idempotent upserts keyed on source identity.

## 4. Data model (core entities)

- **ThreatActor** (+ aliases, external IDs, classification, motivations w/ confirmation state)
- **Campaign**, **IntrusionSet**, **Incident**
- **Malware**, **Tool**, **Vulnerability** (CVE, CVSS, KEV flag, EPSS), **Infrastructure**
  (IP/domain/cert), **Organisation/Country/Victim**
- **TechniqueMapping** — actor/campaign ↔ ATT&CK technique with observed|inferred flag,
  confidence, evidence refs, attack-spec version
- **Evidence** — first-class: source record ref, quote/description, URL, TLP marking,
  collected_at; linked to any entity/assessment/mapping (polymorphic link table)
- **Assessment** — dimension scores + rationale + confidence + author + assessed/review dates;
  immutable history (new row per revision)
- **Relationship** — typed edge between entities with confidence tier
  (`confirmed|assessed|suspected`), evidence links, created_by (system rule id | analyst),
  and reasoning text. Correlations are never anonymous.
- **ACHAnalysis**, **KillChainStageObservation**, **DiamondInstance** for SAT support
- **User/Role/Permission**, **AuditLog**, **IntelligenceReport**, **CollectionRun**

Provenance rule: every externally-sourced row carries `source_id`, `source_ref`,
`collected_at`; analyst rows carry `author_id`, `created_at`. Nothing is silently overwritten.

## 5. Frontend structure (`frontend/`)

Vite + React + TS; TanStack Query for server state, Zustand for UI state (filters, layout).
Routes: Overview · Actors (+ detail workspace with tabs) · Campaigns · Graph (React Flow) ·
ATT&CK matrix (ECharts heatmap w/ drill-down) · Vulnerabilities · Infrastructure · Victims ·
Collection status · Reports · Analysis Workspace (ACH etc.) · Admin. Dark analytical theme,
Tailwind design tokens; severity/confidence rendered consistently via shared components.

## 6. Auth & security architecture

JWT access + refresh with httpOnly cookie option; argon2 password hashing; RBAC roles
(admin/analyst/reader) enforced in FastAPI dependencies on every route; audit middleware
for mutations; rate limiting (slowapi or similar) on auth + search; strict CORS allow-list;
security headers; TLP marking preserved end-to-end from ingestion to export.

## 7. Deployment

Docker Compose: `postgres`, `redis`, `api` (uvicorn), `worker`. Volumes for pgdata/redis.
Env-based config (`pydantic-settings`, `.env`). Health endpoints `/healthz`, `/readyz`.
Design keeps services stateless → future Kubernetes move is a packaging exercise, not a
redesign. No extra infra (graph DB, search cluster) until measured need — PostgreSQL FTS +
recursive CTEs cover MVP graph queries.

## 8. Testing architecture

Backend: pytest unit + API integration (httpx TestClient against ephemeral PG via docker or
pg tmpfs in CI) + connector tests with recorded fixtures. Frontend: Vitest + RTL for
components/logic; Playwright e2e smoke per phase. Security: ruff, bandit, pip-audit/npm audit,
Semgrep (Phase 7). Details: `docs/TEST_STRATEGY.md` (lands Phase 1).

## 9. Open questions → resolved by reviews

Graph query depth/perf at scale; worker job model (queue vs scheduler); report export tooling
(weasyprint vs docx templates); ATT&CK version pinning strategy. Engineer/QA review findings
will be consolidated into DECISIONS.md before Phase 1 starts.
