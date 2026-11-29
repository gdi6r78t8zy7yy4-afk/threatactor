# Backend feasibility review — P0-09

Scope: ARCHITECTURE §3,6,7,8 · STANDARDS §2,4. Reviewer: backend engineer. Date: 2026-11-29.

## Judgements

1. **Module structure (§3): sound, not over-engineered.** Flat `api/v1/*.py` + services/connectors/correlation
   split is right-sized for MVP. Under-specified rather than bloated: no home for domain errors/central handler,
   DB session/Base/provenance mixin, or health-check wiring.
2. **Connector contract (§3): good core (fetch→validate→normalise→upsert+provenance, idempotent).** Missing
   concurrency guard, sync watermarks and explicit SSRF/timeout/size-cap hooks in the ABC itself.
3. **SQLAlchemy-async + Alembic workflow (§3/STANDARDS §2): viable**, but needs async-specific rules codified
   before Phase 1 (eager-loading policy, `sqlalchemy[asyncio]` extra, migration test gate).
4. **Python 3.15: do not adopt for MVP.** Core stack has cp315 wheels now (pydantic-core ≥2.50, SQLAlchemy 2.1.4,
   psycopg-binary), but zstandard/lz4 lack them, orjson's Linux cp315 wheels need glibc ≥2.39 (Debian-12 base
   images fail), and pinned lockfiles lag badly (79/83 sampled projects hit a 3.15 gap). No LTS distro ships it;
   cloud runtimes are preview-only. Pin 3.13 or 3.14, add 3.15 to CI as non-blocking.
5. **Auth (§6): direction right, one exploitable ambiguity.** Testability (§8): real-PG choice is correct, but the
   plan omits worker/correlation/migration testing and conflates TestClient with async httpx usage.

## Deficiencies

### Critical
- **C1 — Auth mode ambiguity = CSRF exposure (§6).** "httpOnly cookie option" leaves dual-mode (cookie + bearer)
  open; cookies for state-changing calls across a CORS'd SPA origin without any CSRF mitigation named in §6 is
  exploitable. STANDARDS §8/skill require a documented CSRF strategy per auth mode. Must resolve to one MVP mode
  (recommend: httpOnly SameSite=Strict/Lax refresh cookie + short-lived access token, Origin-checked) via ADR.

### Major
- **M1 — No token lifecycle (§6).** Refresh rotation, reuse detection, revocation/logout store (Redis jti), and
  TTLs are absent from the doc; stolen refresh tokens otherwise live to expiry. Also unspecified: JWT algorithm
  + key management, first-boot admin bootstrap.
- **M2 — Job-handle contract undefined (STANDARDS §4).** "Long-running operations return job handles" but no
  `GET /api/v1/jobs/{id}` resource shape (status/progress/error) and no worker library chosen (§9 open question).
  Connectors, correlation and report generation all depend on this; blocks Phase 1.
- **M3 — Upsert races under async workers (§3).** Idempotent upserts keyed on source identity can still collide:
  two asyncio connector tasks for one source interleave at awaits even in a single worker container. Contract
  needs per-source job lock (Redis) + `INSERT … ON CONFLICT` discipline, or duplicate-key run failures.
- **M4 — Python pin contradiction (§2 STANDARDS).** "≥3.13 pinned" is a floor, not a pin; combined with §4's
  3.15 wheel gaps above, CI/base-image choice is undetermined. Pin exactly (e.g. `==3.13.*` or `==3.14.*`).
- **M5 — Testing architecture incomplete (§8).** No worker/correlation test strategy, no migration test
  (`alembic upgrade head` on empty DB + seeded data-preserving migration per testing skill), no Redis story for
  tests (fakeredis vs testcontainers). "httpx TestClient" conflates Starlette's sync TestClient with
  `AsyncClient+ASGITransport`; lifespan handling for DB/Redis init unspecified.

### Minor
- **m1 — No error-code registry / status-mapping table (§4 STANDARDS).** Codes need naming convention + stable
  catalogue; domain-error→HTTP map (409 vs 422 etc.) should be normative, not per-task invention.
- **m2 — Module map lacks `core/`/`db/` homes (§3):** typed domain errors + one central exception handler, async
  session factory, declarative `Base`, shared provenance mixin (`source_id/source_ref/collected_at`) reused by
  every externally-sourced table.
- **m3 — No sync-state/watermark fields** (per-source cursor/since-token on CollectionRun) for NVD/TAXII/MISP
  delta pulls; full-sync tolerable MVP but reserve the columns now (§3/§4).
- **m4 — Audit "middleware" can't capture target/before-after hash (§6).** Use service-layer audit hook (skill's
  shared hook); keep middleware only for auth events.
- **m5 — slowapi is per-process in-memory (§6):** wrong with >1 uvicorn worker/replica; specify Redis-backed
  limiter or document single-worker constraint.
- **m6 — RBAC over-engineering risk:** §4's Permission table vs admin/analyst/reader roles — state MVP enforces
  role enum only, permission rows deferred (§3/§4).
- **m7 — Pagination/cursor spec thin (§4):** opaque cursor encoding, default/max `limit`, sort allow-list and
  total-count policy need one normative paragraph.
- **m8 — Alembic env async recipe + naming conventions** (constraint names for autogenerate/rename detection)
  unspecified (§3/§2); SQLAlchemy 2.1 needs explicit `sqlalchemy[asyncio]` extra (greenlet no longer default).

## Required changes

1. ADR before Phase 1: single auth mode, cookie flags, CSRF strategy, refresh rotation + Redis revocation list,
   TTLs, JWT alg/secret handling (§6) — closes C1, M1.
2. Add §3 job model: chosen queue library (arq/RQ/Celery), `jobs` resource shape (`202` + status URL), retry and
   dead-letter policy; close §9 open question (#2) — closes M2.
3. Extend Connector ABC contract in §3: per-source advisory/Redis lock, ON CONFLICT upsert rule, timeout/size-cap
   and host-allow-list hooks, watermark column on CollectionRun — closes M3, m3.
4. STANDARDS §2: replace "≥3.13 pinned" with exact pin (3.13 or 3.14); add CI matrix note to test 3.15 later;
   require `sqlalchemy[asyncio]` and psycopg3 — closes M4, m8.
5. Expand §8: worker + correlation tests, migration tests (empty-DB upgrade + seeded data-preserving), Redis test
   double choice, AsyncClient+ASGITransport with lifespan — closes M5.
6. Add to §3 module map a `core/` package (errors.py domain errors + handler registration, db.py session/Base/
   provenance mixin); add normative error-code registry and pagination paragraph (§4) — closes m1, m2, m7.
7. Clarify audit hook at service layer (§6) and rate-limiter backend; state MVP role-enum-only RBAC — closes
   m4, m5, m6.
