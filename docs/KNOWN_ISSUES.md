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

P9-03 FOLLOW-UP (2026-12-16): the wontfix rationale (shared `get_settings()` contract) stands, but
the least-privilege violation this entry flagged is NOW ACTUALLY FIXED — the worker keeps its
DATABASE_URL (its jobs open engines from settings) but under the **cti_worker** role (no DROP),
not the owner credential; api runs as **cti_api** (DML only); migrations run as **cti_migrate**
via the profile-gated one-shot service. See RUNBOOK "Database roles & secrets" + migration 0025.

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


## KI-007 — refresh rate limiter keyed on socket IP (Closed 2026-12-03)

CLOSED P8-04. New setting `TRUSTED_PROXY_HOPS` (default 0 → unchanged socket-IP keying, the
correct posture for the documented single-host deployment). When set to N>0, /auth/refresh keys
on the Nth-from-right X-Forwarded-For entry ONLY if every entry in the chain parses as an IP —
any garbage falls back to the socket bucket (fail closed; a malformed header must never mint a
fresh limit). The rotation-success counter reset derives the identical key (mypy-enforced since
the helper now takes settings). Caveat unchanged and documented in .env.example: clients forge
everything left of your last trusted hop, so N must equal exactly the proxy hops you own.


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

## KI-010 — dev-only default E2E password committed (Closed 2026-12-03)

CLOSED P8-05. No password literal exists in any tracked file now — pinned by a static scan test
(`tests/test_no_committed_secrets.py`) that walks `git ls-files` and hunts both historical
literals (patterns assembled from fragments so the scanner itself stays clean). Mechanism:
seed_demo.py REQUIRES DEMO_PASSWORD env (exit 2 with guidance otherwise) and force-sets it on
existing demo users, so per-run random passwords keep re-seeded stacks loginable; `make seed-demo`
generates a random one and prints it once when unset; clean-clone-test.sh and Playwright
global-setup each generate their own per run (e2e exposes via process.env; smoke.spec fails fast
if absent). Honest note: git HISTORY still contains the old literals — unavoidable for a local
throwaway dev password, and the seeder's production refusal remains as defence in depth.


## KI-011 — any refresh failure ends the session immediately (Closed 2026-12-03)

CLOSED P8-06. apiJson's single-flight refresh now distinguishes transport-level failure from a
server answer: if fetch REJECTS (no HTTP response at all — laptop lid closed, Wi-Fi drop, API
container restarting) it retries exactly ONCE inside the same shared promise before invoking the
session-lost handler. A definitive HTTP answer (401/403/reuse-detected) is NEVER retried —
replaying a token the server already saw risks tripping family-revocation on a live session, so
the fail-closed posture for real rejections is unchanged. Concurrent 401s still share one
attempt chain (single-flight preserved). Vitest covers all three paths: transient→retry→success,
transient→retry→fail→logout (bounded, no third attempt), HTTP-401→immediate logout with zero
retries.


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

## KI-015 — Coverage misattribution on HTTP-driven async service tests (Minor, CLOSED 2026-12-14 — P8-09, PM ACCEPT d5b0186)

RESOLVED P8-09: `[tool.coverage.run] concurrency = ["greenlet"]` committed (d0b5ee9, backend/pyproject.toml). Measured on an isolated stack: HTTP-driven attribution for `entity_merge_service.py` improved **46.90% → 92.04%** (60 → 9 missing lines); the 9 remaining are a superset of the direct-call reference's 4 missing lines (error branches the HTTP tier never reaches), and the combined full-suite run reaches **98.23%** (missing only [305, 321]). Root cause confirmed empirically: SQLAlchemy asyncio executes DB work inside greenlets, and the default `thread` tracing loses statement attribution after awaits in ASGI-driven tests. Measurement-only — test outcomes identical, no runtime impact observed. The direct-call service-tier tests remain as defence in depth.
**Honest correction:** the original entry claimed `actor_service.py` "under identical HTTP tests did not [show the artifact]" — P8-09's control measurement disproves this: actor_service also improved 86.73% → 95.58% (−10 missing lines). The artifact was broader than recorded.
**Verification:** orchestrator re-ran the unit tier with the config active (98 passed, exit 0) and confirmed `coverage debug config` discovers greenlet from backend/pyproject.toml; the implementing session's full evidence (before/after JSON metrics, stash-controlled environmental drill failures, coverage-gate PASS at overall 96.28 / services 98.25) is recorded in docs/TEST_RESULTS.md.

P7-05 DOCUMENTED: coverage misattribution across HTTP-driven async tests is a tooling artifact (greenlet/ASGI task boundaries); per-module floors + the cross-run gate in scripts/check_coverage.py bound the risk. No product impact.
During P3-06, statement coverage for `entity_merge_service.py` showed post-await lines as
uncovered even though a runtime probe proved the code executed (direct-call tests attributed
correctly; `actor_service` under identical HTTP tests did not). Suspected interaction of
greenlet/asyncio tracing with this module's call pattern. Practical impact is measurement
only, never behavior. Mitigation applied: dedicated service-tier tests
(`tests/test_entity_merge_service.py`) exercise the decision logic directly — module now at
96.5% regardless. Revisit if other services show the same artifact (compare `--cov` JSON
executed_lines against probe runs).

## KI-016 — Manual connector triggers execute inline in the request (Closed 2026-12-03)

CLOSED P8-07. `POST /collection-runs/{name}/trigger` now inserts a 'queued' collection_run row
(new run_status value, migration 0024), enqueues `run_collection` on the arq queue and returns
202 — zero inline collection. The worker job adopts the queued row through the sanctioned runner
with its own engine/session and drives it to terminal; dedup is a pg_advisory_xact_lock + active
check (collection_run is range-partitioned, so PG forbids the global unique index we first wrote
— migration 0025 was dropped before landing). Enqueue failure marks the row failed + 503 so redis
can never wedge a source. Integration tier drives REAL in-process arq workers end-to-end
(enqueue→adopt→success/failure) plus a concurrent-trigger race test; live stack verified 202,
worker adoption and bounded error recording (external fetch blocked by KI-017 DNS recurrence —
the pipeline itself demonstrably worked: queued→running→failed with SsrfError recorded on the row).


## KI-017 — Host DNS egress outage blocks git push and npm installs (Resolved, 2026-12-03)
RESOLVED 2026-12-03: DNS resolution recovered. All local commits pushed to GitHub (`git push origin main`),
npm registry reachable — react-grid-layout/@xyflow/react/echarts installed and P5-05..P5-07 shipped.
pip egress for P6-05 export deps not yet re-proven; verify before starting that task. Original note below:

RECURRED 2026-12-03 (mid P8-07 verification): containers again resolve no external hostname — live
connector fetches failed with SsrfError 'cannot resolve host'. Host-environment issue, outside repo
control; queued-execution pipeline itself verified working (rows recorded terminal failures correctly).

Since 2026-12-02 evening the host cannot resolve any external hostname (`github.com`,
`registry.npmjs.org`). Consequences: all commits since P3-04 green are local-only (retry
automation every 15 min), and Phase 5 frontend tasks P5-05..P5-07 cannot install their new
dependencies (react-grid-layout, @xyflow/react, echarts). Backend work is unaffected — the
full Phase 5 backend (P5-01..P5-04) shipped during the outage. No workaround attempted:
pushing or installing through untrusted relays would violate provenance/security rules.

## KI-020 — No automated backup schedule; RPO is manual-trigger only (Minor, MITIGATED 2026-12-14 → off-host leg CLOSED 2026-12-16 by P9-04; alert-wiring leg remains operator duty per ADR-028 d4)

P9-04 FOLLOWS (2026-12-16, PM gate pending): the off-host-copies residual is CLOSED — encrypted
versioned restic replication of VERIFIED dumps to S3-compatible storage on a schedule (opt-in
`--profile offhost`; only `.verified`-marked dumps whose checksum still matches are copied —
"never claim a good copy that doesn't exist", pinned by test); copy freshness observable via
`/dumps/last-copy-status.json {ok, ts, detail}`; restore-from-S3 proven end-to-end against a
real S3-API target (SeaweedFS test stand-in — MinIO no longer anonymously pullable, verified;
production S3 = config swap). Honest RPO now: local ≤ dump interval; off-host ≤ dump interval +
replication interval (worst case ~48h at daily defaults; tighten BACKUP_OFFHOST_INTERVAL_SECONDS
for ≤24h off-host). REMAINING RESIDUAL (unchanged): the monitoring hook must still be wired to
an actual alerting system — ADR-028 decision 4 records the manual-check posture as a conscious
launch decision with a revisit trigger (multi-operator / SLA / incident).

FINAL STATE (P8-08, PM ACCEPT cec8c0f): capture automated via the opt-in `--profile backups`
sidecar (P7-05) — atomic nightly dumps with sha256 sidecars — AND every capture is now
automatically RESTORE-DRILLED (P8-08): checksum-first verification, scratch-DB restore behind
a marker-based identity guard (the drill refuses any database it did not create — QA review 13
F-02, production-destruction reproduction fixed), platform proof (alembic_version + core
tables), and a `/dumps/last-drill-status.json {ok, ts, detail}` failure marker on every path
including failed captures. Monitoring hook documented in RUNBOOK and tested in all four states
(fresh ok=true → 0; missing/stale/ok=false → alert non-zero). RPO is now bounded to one dump
interval whenever the sidecar profile runs. RESIDUAL (unchanged, revisit trigger = any
production go-live): dumps live on a same-host volume — off-host copies remain an operator
responsibility, and the monitoring hook must be wired to an actual alerting system.
Original note: `scripts/backup-drill.sh` proves dump→restore integrity on demand, but nothing
scheduled it. Worst-case data loss equals time since the last manual dump — potentially
unbounded. Deliberately left open at P7 close-out rather than shipping half-automated infra;
docs/RUNBOOK.md carries interim manual-cadence guidance. Surfaced during P7-03.

## KI-029 — One ingest-status signal fed by both ingestion crons; a dead weekly-only cron stays invisible on ops-status (Minor, Open 2026-12-17 — accepted residual, RunsPage is the cross-check)

P9-07 disposition (orchestrator decision, 2026-12-17): the `ingest-status` ops signal is fed by
both ingestion crons (daily KEV/NVD/EPSS/advisories + weekly ATT&CK pinned re-ingest), last
writer wins — a dead WEEKLY-only cron keeps the file fresh via the daily firing, so ops-status
stays PASS. Detection path for that case: RunsPage (no recent `mitre_attack` scheduled rows).
Data impact ≈ zero while the ATT&CK pin is unchanged (the weekly job re-ingests the same
release; version bumps are a manual ADR-level act per ADR-015, so a silently-dead weekly cron
delays nothing actionable). A dedicated weekly-leg signal (separate status file or a per-leg
detail field) is the clean fix if the cadence ever diverges or the pin becomes frequent —
possible follow-up, not a launch blocker. Pinned semantics today: daily-leg failure → FAIL;
stale beyond OPS_FRESHNESS_SECONDS (48h) → FAIL (dead-daily-cron case); absent → WARN (opt-in).

## KI-028 — Widget catalogue has no role column; admin-only widget visibility is client-side (Minor, Open 2026-12-17 — documented limitation, mitigations in place)

P9-05b surfaced it: `widget_definition` (migration 0019) has no role/visibility column — the
catalogue at `GET /api/v1/widgets` serves every key to every reader+ role. The admin-only
backup-status widget is therefore gated client-side: `ADMIN_ONLY_WIDGET_KEYS` hides it from
non-admins (dropdown + default board), the widget body never fires the request for them
(pinned by tests with msw call counters), and the endpoint itself is admin-only (403 — the
server remains the authority). A hand-crafted layout tile for a non-admin could at worst show
an empty card — unreachable via the UI. This is a pre-existing catalogue design (all four
original widgets are reader-visible, so there was no precedent), not a P9-05b regression.
Cleaner long-term mechanism: a backend role filter on the catalogue (or a `min_role` column)
— future hardening candidate, not a launch blocker. Recorded so the next admin-only widget
inherits the knowledge instead of rediscovering it.

## KI-027 — Bootstrap against a shared cluster leaves cluster-wide deps that block DROP ROLE (Minor, Open 2026-12-16 — documented operational caveat; cleanup recipe recorded)

Found during P9-03 remediation verification: running `bootstrap_db_roles.py` against a SHARED
cluster's main DB (the test stack's `threatactors_test`) leaves (a) four `pg_default_acl`
entries and (b) cti_migrate's schema-CREATE privilege behind — these create cluster-wide
`pg_shdepend` dependencies that block `DROP ROLE` and broke `make alembic-fresh` until they
were revoked (restored as found; shdepend role-deps verified 0 afterwards). The sanctioned
downgrade path self-cleans (`revoke_statements`) — which is why the round-trip tests never hit
this — but any future bootstrap-against-a-shared-cluster operation will re-pollute. Impact is
bounded: operational workflows that run bootstrap against non-ephemeral DBs; the standard paths
(`make migrate` on the dev DB; per-fresh-DB migrations in the test tier) are unaffected.
Cleanup recipe when needed: revoke the role's default-acl entries + schema privileges on the
affected DB. Same "fail loudly by design" family as the cross-DB DROP ROLE note in migration
0025's docstring.

## KI-026 — Backup suites require a live compose stack — impossible under GH Actions service containers (Minor, CLOSED 2026-12-14 — skip-with-reason; strategic alignment recommended)

Found by run 49357610687 (2026-12-14): after the KI-024 redis fix, the integration tier still
failed — this time in `test_backup_sidecar.py` (assertions on capture output) and behind it
`test_backup_drill.py` (compose exec against a nonexistent project). Root cause: both suites
drive REAL containers (`compose run backups`, `compose exec postgres`) against a REAL compose
stack (dev stack locally; threatactors-test under `make ci`), while the GH Actions integration
job runs ephemeral SERVICE CONTAINERS — no compose project exists there, so `PGHOST=postgres`
cannot resolve. Fix: module-level skip with explicit reason when the target compose project has
no running postgres (`db_utils.compose_stack_running()`), following the established
skip_without_dns pattern — environmental premises skip, data-correctness never does. Both
directions proven locally: stack up → 17/17 tests RUN and pass (no silent skipping); no stack →
both suites skip with reason, exit 0.

HONEST RECORD: fourth local/CI divergence caught at close-out (after KI-022 stale cache, KI-024
redis 16-DB, KI-025 .env dependency — same shape every time: the local gate assumed host state
(cache, .env, compose stack) that CI does not have; KI-023's flake was a pure test bug, not a
divergence). The remote integration tier had never run green since P7-03. The two backup suites
still run in EVERY local `make ci` (the single source of gate truth) but never remotely.
Verification COMPLETE: run 49365718281 (2026-12-14, tip fcf85b4) — all nine jobs green;
integration 584 passed + the 2 module-level skips with reasons (601−584 = 17 = the two backup
suites' test count, exactly as designed).

STRATEGIC RECOMMENDATION (deliberately not implemented here — deserves its own careful cycle):
align the CI integration job with `make ci`'s environment (bring up the compose test stack
instead of bare service containers), eliminating the divergence class outright and letting the
backup suites run remotely too. Until then, acceptance = remote-green + local `make ci` green.

## KI-025 — test_backup_drill depended on the host .env (POSTGRES_DB request) — CI integration FileNotFoundError (Minor, CLOSED 2026-12-14 — hermetic-keys fix; see KI-026 for what the same run exposed next)

Found by run 49357610687 (2026-12-14) — the first remote run to REACH the integration tier
after the KI-022 lint fix and the KI-024 redis fix (both confirmed working in that run):
`test_backup_drill.py::_run_drill` requested POSTGRES_DB via env_file_value, which the CI
workflow env block does not set. Locally the gitignored .env silently supplied it; on CI
there is no .env → FileNotFoundError. The requested value was dead weight: backup-drill.sh
uses POSTGRES_DB only as the DEFAULT source-DB argument, and all five call sites pass SRC_DB
explicitly. Fix: request only POSTGRES_USER/POSTGRES_PASSWORD (the values actually used);
local drill suite 5/5 green (exit 0).

HONEST RECORD: the remote integration tier has not run green since P7-03 (12-03) added this
suite — masked in sequence by the lint failures (12-03→12-14, KI-022), then by the redis
16-DB bug (KI-024), one defect per run. Same local/CI divergence class as KI-022/KI-024: the
host .env is a local-only crutch the CI gate cannot see. Verification note: the fix push was
superseded mid-verification — run 49357610687 proved the .env fix necessary but NOT sufficient
(same run exposed KI-026's compose-stack premise behind it). Both now fixed. Verification
COMPLETE (honest scoping): run 49365718281 green — the CI FileNotFoundError mode is gone; the
hermetic-keys fix itself is verified LOCALLY (drill suite 5/5 with stack up), since remotely the
suite now skips at module level (KI-026) before `_run_drill` could read any env.

## KI-024 — CI integration tier: redis service container lacked --databases 32 (Minor, CLOSED 2026-12-14 — step-run redis fix; remote-green verification pending)

Found by the first remote CI run after the KI-022 lint fix (run 49350442383, 2026-12-14): the
integration tier failed with `redis.exceptions.ResponseError: DB index is out of range`. Root
cause: the GitHub Actions redis service container starts with the DEFAULT 16 databases, while
the per-module test DB index map allocates index **17** (test_dashboard.py). P5-04 hit the
identical wall locally and fixed docker-compose.yml with `--databases 32` + a "MUST stay in
sync" comment — but the ci.yml service-container definition never received that fix, and GH
Actions services accept no command arguments. Fix: the integration job now runs redis as a
STEP with `--databases 32` (same digest pin; verified locally — PONG on DB 17 and 31; wait
loop fails the step if redis never starts; YAML parse-checked).

HONEST RECORD — two latent CI bugs masked each other for 12 days: the remote integration tier
has not run green since test_dashboard.py landed (P5-04, 2026-12-02), but every CI run from
12-03→12-14 died at the LINT stage (KI-022's I001 violations) before reaching integration —
and the last green run (12-02, KI-012's evidence) predates the dashboard module. Local
`make ci` stayed green throughout because the compose test overlay carries `--databases 32`:
the local/CI divergence is the same failure class as KI-022 (two gate implementations drifting
apart; only remote verification caught it). Unaffected and deliberately unchanged:
authz-matrix (test_authz.py uses /15 — valid on 16 DBs) and alembic-fresh (no redis usage).
Verification COMPLETE: run 49365718281 (2026-12-14, tip fcf85b4) — the FIRST fully green remote
run post-Phase 8: redis step passed, integration tier 584 passed + 2 module-level skips (the
KI-026 guards) in 171.6s, all nine jobs ✓.

## KI-023 — Flaky byte-equality assertion in the docx export test (Minor, CLOSED 2026-12-14 — fixed per ADR-025)

`test_reports.py::test_docx_export_structure_banner_and_refs` asserted `ok.content == r.content`
between two live docx exports separated by an argon2 login round-trip. python-docx stamps ZIP
entries with the CURRENT time and DOS-time granularity is 2 seconds — any pair of renders
straddling a tick differs byte-wise. Proven 2026-12-14: same-tick renders identical; across-tick
differ at **byte 10** — the exact index of the CI failure. The test passed ~6 full-suite runs by
tick-phase luck, then failed the final make-ci acceptance run. The byte assertion also conflicted
with ADR-025, which scopes docx/pdf determinism as STRUCTURAL ("container metadata is not part of
the analytical record"). Fix: assert parsed-back paragraph-level equivalence (the ADR-025
contract) instead of byte equality — the intent (reader and analyst receive identical rendered
content) is preserved and strengthened; reports suite 12/12 green. Honest note: found on the
third full gate run; filed per the testing skill's flake rule rather than retry-until-green.

## KI-022 — Stale .ruff_cache produced a local false-green; CI lint was red 2026-12-03→12-14 unrecorded (Minor, CLOSED 2026-12-14 — fix + gate hardening shipped)

DISCOVERED during final close-out: the GitHub Actions run for the Phase 8 push failed at the
lint stage — and so had every run since 2026-12-03 (11 days, unrecorded). Two real I001
(import-order) violations in `tests/test_collection_runs.py` + `tests/test_connector_core.py`,
introduced with the P3-era files after the last green CI run (12-02, KI-012's evidence — which
predates those files). Local `make lint`/`make ci` passed throughout: a stale `.ruff_cache`
returned clean results for those files under the config-driven run, while `--no-cache`,
`--select I`, and a cleared cache all reproduced CI's exact errors. The cache-driven false
green is the same FAILURE CLASS as the P7-05 tsc buildinfo incident (incremental state masking
real gate failures).

FIX (2026-12-14): `ruff check --fix` reordering in the two files (pure import order, no
behaviour change — 21/21 tests in both modules green; full-tree `--no-cache` audit showed
exactly these 2 errors and nothing else hidden); `make lint` hardened with `--no-cache` so
gate truth never depends on cache state (CI runners are cache-free by construction — local
and CI now analyze identically); mypy verified clean with `--no-incremental` at the same time
(ruling out the class for the typecheck gate today). HONEST RECORD GAP: the 12-03 CI failures
were never triaged when they happened — KI-012 was closed on the 12-02 green run and subsequent
red runs went unnoticed until close-out. Recommendation: treat any cached-incremental gate as
untrusted after config changes; if mypy/tsc staleness ever recurs, apply the same `--no…`
treatment (verified clean today, so not changed preemptively).

## KI-021 — BACKUP_KEEP_COUNT leading-zero values misparse (Minor, CLOSED 2026-12-16 — folded into P9-04)

P9-04 FOLLOWS (2026-12-16): fixed red-first in the "next scheduled-backup.sh touch" this entry
waited for — RED 51ff818 (pinning test: leading-zero `08`/`014`/`0078` must warn + disable
pruning; pre-fix it reproduced the octal arithmetic syntax error) → GREEN afda8d2 (keep-count
case pattern now accepts only `^[1-9][0-9]*$`; leading zeros, non-digits and empties are invalid
→ pruning disabled with a warning; `*` → PRUNE=1; arithmetic only ever sees clean decimal).
Verified under busybox ash. The same parsing discipline applies to the new BACKUP_OFFHOST_KEEP
(pinned by test_offhost_keep_count_leading_zero_rejected).

QA review 13 finding F-10 (re-review f3fbc96, dispositioned ACCEPT-as-recorded by PM cec8c0f):
the F-03 validation accepts `014` (contains a nonzero digit → PRUNE=1) but `$((KEEP + 1))`
evaluates leading-zero values as OCTAL in busybox ash → bounded over-prune of ~2 older
duplicate dumps. Worse: `09`/`018`/`0078` are fatal arithmetic syntax errors that abort the
prune subshell — direction SAFE (nothing deleted, sidecar exits 0, pruning silently skipped
with no warning beyond the shell error). Reproduction + measurements: docs/reviews/13-p8-08-qa.md
re-review section. Fix candidate: reject leading zeros in the F-03 case pattern (one line) —
deliberately not shipped post-ACCEPT to avoid an unreviewed change at close-out; QA judged
non-blocking and the trigger is any future edit of the script.

## KI-019 — SSRF connect-time rebinding window (Closed 2026-12-03)

CLOSED P8-03. `SSRFSafeAsyncTransport` (app/connectors/base.py) now owns the production dial:
it resolves the host itself, vetoes EVERY returned address against the private/loopback/
link-local/metadata/CGNAT/reserved list (mixed public+private A records fail closed), then pins
the TCP connection to a validated IP — Host header and `sni_hostname` extension preserved so
virtual hosting and TLS certificate verification stay correct. The address vetted IS the address
connected to; httpcore no longer resolves independently on the connector path. `safe_http_url`
remains as first-line fast-fail (scheme/symlink checks, cheap rejection before any resolver
call). Decimal-int IP forms are covered because the check runs on RESOLVED output. Unit tier: 7
tests with fake resolvers + stub inner transport (no sockets leave the process); live: 1.5 MB
HTTPS fetch from attack.mitre.org through the pinned transport with real cert verification,
metadata IP refused.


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
