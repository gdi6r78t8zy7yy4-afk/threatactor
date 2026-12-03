# Known Issues

Honest record of incomplete or imperfect work. Severity: Critical / Major / Minor. Status: Open / Mitigated / Closed.

---

## KI-001 — Uvicorn prints plaintext traceback outside JSON log pipeline (Closed 2026-12-03)

CLOSED (P7-05): uvicorn now starts with --log-config uvicorn_log_config.json (shipped in image); server/access/error logs incl. ASGI tracebacks flow through JsonLogFormatter. Pinned by tests/test_logging.py; verified live on rebuilt dev stack.
Found by QA review 07 (QA-04), P1-01. Unhandled exceptions are logged correctly as structured
JSON with request id by our central handler, but uvicorn's ServerErrorMiddleware additionally
emits a second plaintext traceback to stderr outside the JSON pipeline. Cosmetic/operational
only: no secret leakage observed in test probes, but log shippers will see mixed formats.
Fix candidate: custom `--log-config` or logging filter suppressing the `uvicorn.error` traceback
record; schedule with P1-07 (CI/logging polish).

## KI-002 — arq worker emits duplicate startup/log lines (Closed 2026-12-03)

CLOSED (P7-05): removed logging.basicConfig from worker settings and set arq tree propagate=False — each line prints once via arq's own handler. Pinned by tests/test_logging.py; verified live.
Found during P1-02. The `arq` CLI applies its own `logging.config.dictConfig` at startup while
`app/workers/settings.py` also configures a root handler, so worker log records appear twice
(arq plain-text format + our basicConfig format). Cosmetic only — the required "Starting worker
for 1 functions: noop_ping" line is present and parseable. Fix candidate (P1-07 logging polish):
let arq's dictConfig own the `arq.*` tree but swap its formatter for JsonLogFormatter, or set
`logging.getLogger("arq").propagate = False` and drop the root handler in worker settings.

## KI-003 — Worker container receives DATABASE_URL it does not use (Closed 2026-12-03 — wontfix)

RESOLVED AS WONTFIX (P7-05 triage): verified `app.workers.settings` reads only REDIS_URL; DATABASE_URL is present because `get_settings()` validates REQUIRED_VARS for every process. Removing it would break the shared config contract for zero benefit.
P1-02 passes `DATABASE_URL` to the worker because `app.core.config.Settings` requires it at
startup; arq itself only needs Redis. Violates least privilege once per-service DB roles exist.
Fix with P1-03 role creation: give api/worker separate Postgres roles and drop DATABASE_URL from
the worker service (or split a WorkerSettings config that omits it).

## History
- 2026-11-30 File created (P1-01 QA review).

## KI-004 — Relationship rule-cap CHECK deferred to Phase 4 (Closed 2026-12-03)

CLOSED (P7-05 triage): the rule-cap CHECK DID land with migration 0013 (`created_by NOT LIKE 'rule:%' OR confidence = 'suspected'`) and is exercised by relationship tests. Description was stale.
P1-03 baseline has no relationship table yet; the schema-level "rule-created rows capped at
suspected" CHECK (ARCHITECTURE §4) lands with that table. CHECK-constraint test pattern is
established now via ck_api_tokens_expiry_after_creation — Phase 4 must reuse it.

## KI-005 — audit_log partition window expires 2027-12 (Closed 2026-12-03)

CLOSED P8-01. Wording correction (honest): the original text implied inserts would fail after
2027-12 — they never will, because 0002/0005 created DEFAULT catch-all partitions. The real risk
was silent accumulation into the default partition (index bloat, lost pruning). Fix: migration
0022 adds idempotent `ensure_future_partitions(months_ahead)` covering BOTH audit_log and
collection_run; the arq worker calls it daily at 03:15 UTC (first real cron job — see KI-016
progress note in HANDOVER). Live proof on dev DB: probe row dated 2031-06 routed to explicit
`audit_log_2031_06`, not the default partition.


## KI-006 — users.updated_at not auto-maintained (Closed 2026-12-03)

CLOSED P8-02. Verification found the reality was worse than described: no app code ever issued
UPDATE users at all, so updated_at was frozen at insert time for every row. Fix: migration 0023 —
generic `set_row_updated_at()` plpgsql function (bumps only when NEW.updated_at IS NOT DISTINCT
FROM OLD, i.e. the statement didn't set it itself → explicit backfill values stay authoritative)
+ BEFORE UPDATE trigger on users. Zero app-code change; function is reusable for future tables.


## KI-007 — refresh rate limiter keyed on socket IP (Minor, Accepted 2026-12-03)

P7-05 ACCEPTED FOR MVP: correct behind the documented single-host 127.0.0.1-only deployment; multi-instance/proxied deployments must terminate X-Forwarded-For at a trusted proxy first — added to RUNBOOK.
P1-04 limits /auth/refresh per request.client.host. Behind proxies this is the LB address and
behind NAT many users share one key; needs proxy-aware client-IP resolution with a trusted
X-Forwarded-For hop count — schedule with ops hardening (Phase 7) or earlier if we front the API.

## KI-008 — api_token.created/revoked audit rows written but not test-asserted (Closed 2026-12-03)
Code path exercised by bearer-token tests; explicit audit-row assertions to be added when P1-05
authz work touches these endpoints. Deep (>2-level) refresh-family lineage revoke is proven via
direct SQL probe but only single-level in unit tests — extend with the authz suite.

## KI-009 — TLP filter is a library contract until Phase 2 entities land (Closed 2026-12-03)

CLOSED (P7-05 triage): superseded by implementation — Phase 2+ read/export paths enforce filter_by_clearance at the service layer and tests/test_tlp_boundary.py proves end-to-end filtering + publish blocking through the API, not just the library contract.
app/core/tlp.py is the named fail-closed enforcement point and is unit-tested with fixture data,
but no domain read/export paths exist yet to wrap. When Phase 2 repositories arrive they must return
results through filter_by_clearance; P1-07 CI static check must flag service read functions returning
records without it. Authz manifest likewise covers only the current 8 auth-surface routes — new
routes land as TBD and fail until declared (generator preserves existing expectations).

## KI-010 — dev-only default E2E password committed (Minor, Accepted 2026-12-03)

P7-05 ACCEPTED: default exists solely so local e2e runs without secret distribution; E2E_PASSWORD env override is honoured and CI never uses the dev stack. Production has no path that reads it.
frontend/e2e defaults to `E2E_PASSWORD ?? "E2e-Sm0ke-Passw0rd!"` for local compose seeding only;
overridable via env. Acceptable while the stack is localhost-bound; must be removed or vault-sourced
before any non-local deployment (Phase 7 hardening).

## KI-011 — any refresh failure ends the session immediately (Minor, Accepted 2026-12-03)

P7-05 ACCEPTED: ending the session on any refresh failure is deliberate fail-closed posture (possible token reuse). UX cost accepted over the replay risk.
apiJson treats every non-ok /auth/refresh response as a dead family → session-lost handler + login
redirect. A transient backend 5xx during rotation therefore logs the user out. Deliberate P1-06
trade-off to guarantee no retry loops against revoked families; refine with status-code
discrimination (401/403 vs 5xx/backoff) when reliability work lands.

## KI-012 — CI workflow has never executed on GitHub (Minor, CLOSED 2026-12-02)
`.github/workflows/ci.yml` is validated by YAML parse + job-chain inspection and every stage's
command is proven locally via `make ci` (all green 2026-12-02), but the repo has no remote yet —
no actual Actions run exists. First push to GitHub must confirm service-container health checks,
artifact plumbing and the gitleaks binary install step; treat first green run as acceptance evidence.

## KI-013 — Cross-run coverage regression gate unproven until first main push (Minor, CLOSED 2026-12-02)
`check_coverage.py --baseline` semantics (strict: any drop below baseline fails; equal passes) are
unit-tested, but the artifact round-trip (main emits → PR downloads) only exercises on GitHub.
Until then local runs use floors only unless `.coverage-baseline.json` is present.

Resolution: proven on GitHub Actions — run 46881834157 (main, 2026-12-02) completed with all
nine stages green including coverage-gate; service-container health checks, artifact plumbing
(needs `include-hidden-files: true` for dot-prefixed `.coverage.*`, fixed in 2446458) and the
gitleaks install step all verified. PR-side baseline download still unexercised (no PR flow in
use yet) — first PR run will confirm that leg.

## KI-014 — assessment.weights_version is a placeholder, not an FK (Minor, Closed 2026-12-02)
Closed by P4-07: migration 0017 creates `weight_set` (versioned, single-active partial unique index) and adds
`fk_assessment_weights_version` after backfilling historical rows to v1; new assessments are pinned at creation
by `assessment_service.create_assessment`. Regression proves pins survive activation of newer sets.

## KI-015 — Coverage misattribution on HTTP-driven async service tests (Minor, Accepted 2026-12-03)

P7-05 DOCUMENTED: coverage misattribution across HTTP-driven async tests is a tooling artifact (greenlet/ASGI task boundaries); per-module floors + the cross-run gate in scripts/check_coverage.py bound the risk. No product impact.
During P3-06, statement coverage for `entity_merge_service.py` showed post-await lines as
uncovered even though a runtime probe proved the code executed (direct-call tests attributed
correctly; `actor_service` under identical HTTP tests did not). Suspected interaction of
greenlet/asyncio tracing with this module's call pattern. Practical impact is measurement
only, never behavior. Mitigation applied: dedicated service-tier tests
(`tests/test_entity_merge_service.py`) exercise the decision logic directly — module now at
96.5% regardless. Revisit if other services show the same artifact (compare `--cov` JSON
executed_lines against probe runs).

## KI-016 — Manual connector triggers execute inline in the request (Minor, Accepted for MVP 2026-12-03)

P7-05 ACCEPTED FOR MVP: all connector execution remains inline in the request (FetchPolicy-bounded) and the arq worker still carries only noop_ping — honest state, not a queue-backed pipeline. Registry/runner boundary keeps the migration to queued execution a transport swap; named as top post-project follow-up in HANDOVER.
P3-07 `POST /collection-runs/{name}/trigger` awaits the full collection inside the HTTP request
(bounded by FetchPolicy timeouts). Acceptable for admin-initiated MVP runs; long bundles risk
gateway timeouts. Move execution to the arq worker queue when Phase 4/6 worker work lands —
the registry + runner boundary makes this a transport swap, not a redesign.

## KI-017 — Host DNS egress outage blocks git push and npm installs (Resolved, 2026-12-03)
RESOLVED 2026-12-03: DNS resolution recovered. All local commits pushed to GitHub (`git push origin main`),
npm registry reachable — react-grid-layout/@xyflow/react/echarts installed and P5-05..P5-07 shipped.
pip egress for P6-05 export deps not yet re-proven; verify before starting that task. Original note below:

Since 2026-12-02 evening the host cannot resolve any external hostname (`github.com`,
`registry.npmjs.org`). Consequences: all commits since P3-04 green are local-only (retry
automation every 15 min), and Phase 5 frontend tasks P5-05..P5-07 cannot install their new
dependencies (react-grid-layout, @xyflow/react, echarts). Backend work is unaffected — the
full Phase 5 backend (P5-01..P5-04) shipped during the outage. No workaround attempted:
pushing or installing through untrusted relays would violate provenance/security rules.

## KI-020 — No automated backup schedule; RPO is manual-trigger only (Minor, Open — capture automated P7-05, drill/off-host remain manual)
`scripts/backup-drill.sh` proves dump→restore integrity on demand, but nothing schedules it.
Worst-case data loss equals time since the last manual dump — potentially unbounded. Proper fix:
nightly `pg_dump` to durable storage + weekly automated drill wired into CI or cron, with alerting
on non-zero exit. Deliberately left open at P7 close-out rather than shipping half-automated infra;
docs/RUNBOOK.md carries interim manual-cadence guidance. Surfaced during P7-03.

## KI-019 — SSRF cap resolves DNS at validation; connect-time re-resolution leaves a rebinding window (Minor, Accepted 2026-12-03)

P7-05 ACCEPTED RISK (Minor): window is bounded by short token TTL and requires an already-stolen cookie from the same host — deployment binds all ports to 127.00.1. Connect-time IP pinning in safe_http_url noted as hardening follow-up.
`safe_http_url` resolves the target hostname and vetoes private/link-local/metadata addresses
before the request is issued, and every redirect hop is revalidated. But httpx performs its own
DNS resolution when connecting: a hostile DNS operator could answer validation with a public IP
and connect-time with 169.254.169.254 (classic rebinding). Closing it properly means pinning the
socket to the validated address (custom resolver or connect-by-IP with Host header) — a real but
contained risk: connector base URLs are admin-configured, not analyst-supplied per request.
Found during P7-01 probe audit; probes in tests/test_ssrf_probes.py pin everything that IS covered.

## KI-018 — Gate runs captured tail output without exit codes; 6 pre-existing mypy errors slipped through (Resolved, P6-03)
Since at least P5-02 (f6bf5b5), `app/services/graph_service.py` carried 6 mypy arg-type/comparison
errors from a wrong local annotation (`neighbours()` annotated `list[tuple[str, Any]]`, actually
yields `(type,id)` tuple keys). Runtime behaviour was always correct — the full test suite covered
it and stayed green. They escaped detection because gate commands piped mypy through `tail -1` and
I read the summary line without checking the exit code; several "gates PASS" reports therefore
understated what had actually been verified. Fixed in 60fa5fc (annotation only, zero behaviour
change). Process fix applied: every gate run now echoes explicit exit codes (`MYPY:$?`, `BANDIT:$?`)
and the full error list is inspected on any non-zero. Lesson recorded per AGENTS.md §5/§8: a check
whose output isn't read cannot pass anything.
