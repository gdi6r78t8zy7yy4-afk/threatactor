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

## History
- 2026-11-30 File created (P1-01 QA review).
