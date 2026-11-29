# Roadmap

Status: **v0.1 draft** — consolidated after specialist reviews (steps 8–11), then Accepted.
Execution is strictly sequential; estimates are effort-ordered, not calendar promises.

## Phase 0 — Development organisation · IN_PROGRESS → DONE this session

Deliverables: `.opencode/agents/` ×10 · `.opencode/skills/` ×14 · `AGENTS.md` · docs set
(assessment/architecture/standards/decisions/roadmap/tasks) · discoverability verified ·
CTI+Threat Modeller analytical review, engineer architecture reviews, QA security review —
one subagent at a time — consolidated into this roadmap.

Exit gate: all agents/skills loadable; reviews recorded in DECISIONS.md; Phase 1 tasks READY.

## Phase 1 — Foundation · NEXT

Deliver: backend+frontend scaffolds, Postgres/Redis via Compose, Alembic baseline, auth
(JWT + argon2), RBAC (admin/analyst/reader), API conventions incl. error envelope + audit log,
structured logging, CI (ruff/mypy/bandit/tests; eslint/vitest), Makefile.

Acceptance: app starts via documented commands · migrations apply to fresh DB · login/logout/refresh
works with RBAC denial tests · `/healthz`+`/readyz` green · frontend renders authenticated shell
against real API · CI green.

## Phase 2 — Threat actor management

Actor model + CRUD, aliases, external IDs, classification/motivations (confirmed|assessed|unknown),
targeting, capabilities, evidence-linked assessments with immutable history, search/filter (FTS).
Acceptance: analyst can create/edit/search actors; multi-alias; evidence attached to every assessment;
history preserved; tests green.

## Phase 3 — Intelligence ingestion

Connector framework + MITRE ATT&CK STIX bundle, CISA KEV, CISA advisories (RSS), NVD, EPSS, MISP,
STIX/TAXII foundation; normalisation → entity resolution → dedup with provenance; run log/health UI.
Acceptance: real data ingested from ≥4 public sources · duplicates handled idempotently · failed runs
recoverable · provenance preserved · connector tests use recorded fixtures + one live smoke each.

## Phase 4 — Analytical engine

ATT&CK mappings (observed/inferred, confidence, version-pinned), Diamond Model relationships,
Kill Chain observations, campaigns CRUD+linking, explainable correlation rules, ACH workspace,
confidence model, assessment scoring with configurable weights + history.
Acceptance: end-to-end actor analysis possible · every relationship inspectable to evidence ·
hypotheses comparable · no auto-attribution from weak signals (negative tests prove this).

## Phase 5 — Visualisation

Dashboard w/ configurable widgets, actor detail workspace tabs, React Flow intelligence graph with
filters/time/confidence tiers/drill-down, ATT&CK matrix heatmap, campaign timeline, MapLibre targeting
map, vuln overview, collection status page.
Acceptance: all views on real DB data · filtering + drill-down work · loading/error/empty states · Playwright smoke green.

## Phase 6 — Reporting

Strategic/operational/tactical report generation from live data, templates, PDF+DOCX export,
references preserved, fact/claim/assessment/hypothesis labelling, confidence statements.
Acceptance: generated reports complete & readable; exports verified by opening artefacts.

## Phase 7 — Hardening

Security review (authz matrix, SSRF/injection/XSS tests), perf tuning + DB indexes, backup/restore
drill, monitoring/logging polish, runbooks, final acceptance test suite.
Acceptance: no open Critical findings · documented deploy from clean clone · restore drill recorded.

## Standing policies

TDD per ADR-005 · PM gate on every task · one subagent at a time (ADR-004) · honest status in TASKS.md.
