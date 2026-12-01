# Known Issues

Honest record of incomplete or imperfect work. Severity: Critical / Major / Minor. Status: Open / Mitigated / Closed.

---

## KI-001 — Uvicorn prints plaintext traceback outside JSON log pipeline (Minor, Open)
Found by QA review 07 (QA-04), P1-01. Unhandled exceptions are logged correctly as structured
JSON with request id by our central handler, but uvicorn's ServerErrorMiddleware additionally
emits a second plaintext traceback to stderr outside the JSON pipeline. Cosmetic/operational
only: no secret leakage observed in test probes, but log shippers will see mixed formats.
Fix candidate: custom `--log-config` or logging filter suppressing the `uvicorn.error` traceback
record; schedule with P1-07 (CI/logging polish).

## KI-002 — arq worker emits duplicate startup/log lines (Minor, Open)
Found during P1-02. The `arq` CLI applies its own `logging.config.dictConfig` at startup while
`app/workers/settings.py` also configures a root handler, so worker log records appear twice
(arq plain-text format + our basicConfig format). Cosmetic only — the required "Starting worker
for 1 functions: noop_ping" line is present and parseable. Fix candidate (P1-07 logging polish):
let arq's dictConfig own the `arq.*` tree but swap its formatter for JsonLogFormatter, or set
`logging.getLogger("arq").propagate = False` and drop the root handler in worker settings.

## KI-003 — Worker container receives DATABASE_URL it does not use (Minor, Open)
P1-02 passes `DATABASE_URL` to the worker because `app.core.config.Settings` requires it at
startup; arq itself only needs Redis. Violates least privilege once per-service DB roles exist.
Fix with P1-03 role creation: give api/worker separate Postgres roles and drop DATABASE_URL from
the worker service (or split a WorkerSettings config that omits it).

## History
- 2026-11-30 File created (P1-01 QA review).

## KI-004 — Relationship rule-cap CHECK deferred to Phase 4 (Minor, Open)
P1-03 baseline has no relationship table yet; the schema-level "rule-created rows capped at
suspected" CHECK (ARCHITECTURE §4) lands with that table. CHECK-constraint test pattern is
established now via ck_api_tokens_expiry_after_creation — Phase 4 must reuse it.

## KI-005 — audit_log partition window expires 2027-12 (Minor, Open)
Baseline pre-creates monthly partitions through 2027-12; afterwards rows fall to the DEFAULT
partition (no data loss, degraded pruning). Needs a recurring extension job — schedule with
P1-07 (CI/maintenance tooling) or Phase 7 ops hardening.

## KI-006 — users.updated_at not auto-maintained (Minor, Open)
No DB trigger; application layer must set it on update (Phase 2 service discipline).
