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
