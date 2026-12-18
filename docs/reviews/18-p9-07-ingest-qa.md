# Phase 9 QA review 18 — P9-07: daily scheduled ingestion (arq crons) + ingest-status ops signal (2026-12-17)

Independent review by the qa-security-engineer subagent (ADR-027 pipeline, sequential dispatch).
I did not produce any of the work under review. Every load-bearing claim was re-executed myself —
the full regression surface (unit 217 / integration 665 / authz 323 / ops-status 36 / frontend 94,
ruff/mypy/bandit/gitleaks/worker-smoke, both live feed smokes), the red-phase reproduction, the
read-path pin mutation (both directions), the producer→reader attack battery (six classes), the
heartbeat-test teeth check, the Dockerfile named-volume ownership proof (build + control), the
live ops-status run on the dev stack, and — decisively — **two live probes against the real arq
0.28.0 runtime that the test suite structurally cannot see**. Commands and raw results (with exit
codes, per KI-018 — pipestatus for piped runs) are in §Evidence. Review pinned to `3d1fa71`
(branch `main`, clean tree before and after; dev + test stacks left exactly as found; every
scratch image/volume/container/dir removed — see §Cleanup).

Commits under review:

- **P9-07** red `d29aaad` (test-only: 15 unit + 13 integration + 8 ops-status tests + SIGNALS
  tuple, +1182 — ModuleNotFoundError red) → green `af9c830` (`app/workers/ingest.py` 451 lines,
  WorkerSettings crons, config knobs, compose worker volume + passthroughs, Dockerfile
  `/ingest-status` pre-create+chown, `.env.example`, ops-status.sh ingest-status signal) →
  gate fixes `b44fcb7` (ruff/mypy; `%`→f-string byte-identical; ctx annotation + cast; no
  behaviour change — diff verified) → doc fold `2bf4bad` (RUNBOOK daily-ingest + structural fix,
  Makefile help, KI-029, TEST_RESULTS, TASKS). `46ad4ff`/`3d1fa71` are user doc-pass commits,
  out of scope per the brief.

Acceptance: docs/TASKS.md row P9-07 · context: ADR-028 decision 5 (daily automated refresh;
ATT&CK weekly PINNED re-ingest, version bumps manual per ADR-015), ADR-028 d4 (manual-check
monitoring posture), P8-07 queued→run_collection machinery (KI-016), P8-08 status-file byte
contract, QA-17 F-05-04 anchored-ok + directory-is-error hardening, KI-021 (numeric knobs),
KI-029 (filed by this wave, orchestrator-dispositioned).

## Verdict

| Task | Verdict | Findings |
|---|---|---|
| P9-07 (crons + ingest-status signal) | **REJECT** | F-18-01 (**Critical**); F-18-02 (**Major**); F-18-03, F-18-04, F-18-05, F-18-06 (Minor) |

**Stated plainly: two findings block DONE.**

- **F-18-01 (Critical)** — the ingest crons **do not work under the real arq runtime**. arq 0.28.0
  hands every job coroutine a **dict** ctx (the pool nested at `ctx['redis']`), not the pool;
  `_open_queue` treats any non-None ctx as the queue, so every production cron firing fails all
  legs with `AttributeError: 'dict' object has no attribute 'enqueue_job'`. Proven live against
  arq itself (§Probe 1). The docstring's premise ("arq's `dict` annotation is stale; the runtime
  passes the pool") is false for the shipped arq, and the suite structurally cannot see this:
  every test calls the jobs directly (`None` → lazy client, or a real `ArqRedis`), and the only
  test that registers the crons under a live Worker disables the cron bodies
  (`INGEST_ENABLED=false`). The acceptance criterion "cron registration + **job execution** proven
  on the test stack" is met only for a call path arq never takes. The headline feature — daily
  automated refresh — does not refresh.
- **F-18-02 (Major)** — `RUN_TIMEOUT_SECONDS=900` is **unreachable**: arq's default `job_timeout`
  is 300s, `cron()` defaults `timeout=None`, and WorkerSettings overrides neither, so arq cancels
  a cron firing that runs past 300s **mid-wait, before any status publish**. Proven live against
  arq (§Probe 2). The wave's stated failure-observability contract ("every firing writes the
  status file"; the `TIMEOUT(not terminal within 900s)` token) is dead code in production, and a
  persistently-slow firing leaves the previous day's `ok=true` file serving PASS for up to 48h —
  a masking window the anti-masking discipline exists to prevent (it self-resolves to stale FAIL,
  never a permanent false PASS).

Everything else held under attack: the status-file contract survived the six-class battery, the
read-path pin catches script-side drift (mutation-proven), the dead-cron/stale/absent/WARN-never-
fails semantics are correct and use the SHARED freshness window (knob-flip proven), the heartbeat
test has teeth on the same key ops-status reads, the Dockerfile deviation is **required**
(control-proven: without it the non-root worker cannot write a fresh named volume), the cadence
matches ADR-028 d5 (weekly-pinned over the brief's "daily" — correct override), the red phase was
honest (exact 14-failed/22-passed reproduction; the count-pins demanded the new signal, not
weakened), and every claimed regression count re-executed green. The remediation path for both
blockers is small (§Findings); the PM items to weigh are in §PM must-weigh.

## Findings

| ID | Severity | File:line | Issue | Suggested fix |
|---|---|---|---|---|
| F-18-01 | **Critical** | `backend/app/workers/ingest.py:171-179` (`_open_queue`), call sites `:350`/`:413`, false premise in docstring `:340-342`; runtime truth: arq 0.28.0 `worker.py:582` (`ctx = {**self.ctx, **job_ctx}`), `:595` (`function.coroutine(ctx, ...)`), `:361` (`self.ctx['redis'] = self.pool`), `:754-767` (`run_cron` ENQUEUES the cron as a normal job) | **The crons are broken under the real arq runtime.** arq 0.28.0 passes cron coroutines a **dict** (`{'redis': <ArqRedis>, 'job_id', 'job_try', 'enqueue_time', 'score'}`) — the pool is nested, not the argument. `_open_queue` returns any non-None ctx as the queue → `queue.enqueue_job` → `AttributeError` → caught by `_schedule_connector`'s `except Exception` → every leg's queued row marked failed. Reproduced live (§Probe 1, real arq Worker): `scheduled_ingest(<arq ctx>)` → `'scheduled-ingest:failed'`, 4× `collection_run` rows `failed` with `error_summary="Enqueue failed: AttributeError: 'dict' object has no attribute 'enqueue_job'"`, status file `ok=false`; weekly leg identically. The suite cannot see it: all tests call the jobs directly (`None`/`ArqRedis` — the CONTROL leg of the probe, which works: 4× success), and the heartbeat test's registered crons are neutralised by `INGEST_ENABLED=false`. The docstring claim that arq's `WorkerCoroutine` `dict` annotation "is stale" is false for 0.28.0 — the annotation matches the runtime. The `maintain_partitions` precedent does NOT transfer: that job works because it **ignores** ctx entirely (as does `run_collection`), not because of its annotation. Mitigation (why not worse): the failure is loud — `ok=false` → ops-status FAIL + failed rows in RunsPage; no data corruption, no orphan queued rows, no retry storm (the job returns normally). But ingestion never happens. | Unwrap or ignore arq's actual ctx contract. Two honest options: (a) in `_open_queue`, `if isinstance(ctx, Mapping) and "redis" in ctx: return ctx["redis"], False` before the pass-through (reuses the worker's pool); or (b) follow the codebase's own job precedent — ignore ctx and ALWAYS build the lazy client (`ArqRedis.from_url`) exactly as the proven CONTROL path does (slightly more connection churn per firing; negligible for a daily cron). Either way: correct the docstring (it codifies a false claim about arq), and add the missing regression tier — a test that calls BOTH jobs with the real arq ctx shape (`{'redis': <live ArqRedis>, ...}`) against the test stack, asserting the legs actually enqueue and succeed (the §Probe 1 attack leg is the template; ~30 lines reusing the `_run_with_worker` idiom). Fold before PM acceptance. |
| F-18-02 | **Major** | `backend/app/workers/ingest.py:62-66` (`RUN_TIMEOUT_SECONDS = 900`), `backend/app/workers/settings.py:60-69` (`cron_jobs` — no `timeout=` on either ingest cron, no `job_timeout` on WorkerSettings); arq 0.28.0 `worker.py:204` (`job_timeout: SecondsTimedelta = 300`), `:575` (`timeout_s = self.job_timeout_s if function.timeout_s is None else ...`), `cron.py:141` (`timeout=None` default) | **The 900s wait deadline can never be reached — arq kills the firing at 300s, mid-wait, before any status publish.** `cron()` defaults `timeout=None` → CronJob falls back to the Worker's `job_timeout` (default 300s; WorkerSettings sets none). Proven live (§Probe 2, real arq Worker at job_timeout=1): a cron coroutine running past the timeout receives `CancelledError`, `jobs_failed=1`, no completion marker. Consequences under the shipped config: a firing whose legs take 300–900s (degraded feed, slow DB) is cancelled inside `_await_runs` → the `finally` disposes the engine → **no `_publish_status` for that firing** → the status file keeps the PREVIOUS firing's `ok=true` ts and serves PASS while ingestion is failing, until the file ages past 48h (stale FAIL). The designed `TIMEOUT(not terminal within 900s)` token — the wave's dead-worker diagnostic — appears in production never; it is reachable only in tests (which patch `RUN_TIMEOUT_SECONDS=2` and bypass arq's `run_job` timeout by calling the job directly). The module docstring's contract ("every firing writes … a cron that stops firing ages the file … and the signal FAILs") is thereby falsified for the over-300s firing class. Happy path is unaffected (connectors are capped at minutes and the legs run in parallel, so normal wall-clock ≪ 300s). | Make the job's arq timeout exceed its internal deadline: `cron(scheduled_ingest, ..., timeout=RUN_TIMEOUT_SECONDS + margin)` (cron() supports `timeout=`; same for the weekly cron), or set `WorkerSettings.job_timeout ≥ 1200` (note: that widens the cap for ALL jobs incl. `run_collection` — the per-cron `timeout=` is the surgical fix), or lower `RUN_TIMEOUT_SECONDS` below 300. Then add a consistency pin — e.g. a unit test asserting `RUN_TIMEOUT_SECONDS < the effective arq timeout for both crons` (read the registered CronJob's `timeout_s`/Worker `job_timeout`) — because this is exactly the cross-layer constant drift that no current test can see (§Probe 2 class). |
| F-18-03 | Minor (test gap) | `backend/tests/test_ops_status_script.py:1114-1131` (`test_ingest_read_path_source_pins` — reads the SCRIPT only) | The read-path pin catches script-side drift (mutation-proven: renaming the volume default in the script fails the pin, §Mutation battery) but nothing pins the COMPOSE side. Mutation-proven the other way: renaming/removing the worker's `ingest-status` volume in `docker-compose.yml` leaves all 36 tests green. Functional impact degrades gracefully for a volume-NAME drift (the fast path misses → the compose-run fallback reads via the service definition regardless), but a removed MOUNT would mask a healthy ingest as WARN-absent (the worker writes into the ephemeral container FS; the one-off reader never sees it). Same gap class exists for the backup legs (pre-existing posture), so this is consistent-with-repo rather than a regression. | Cheap closure: extend the source-pin test (or add one) to parse `docker-compose.yml` and assert the worker service mounts the `ingest-status` volume at `/ingest-status` — same harness as the script pins, no stack needed. |
| F-18-04 | Minor (docs) | `backend/app/workers/settings.py` (WorkerSettings), `docs/RUNBOOK.md` daily-ingest section (absent); the constraint is real per arq `worker.py:203` (`max_jobs: int = 10`) + `ingest.py:62-66` | The waiting cron job occupies one worker slot for up to its timeout; with `max_jobs=1` it would starve the very `run_collection` jobs it waits for (every firing → TIMEOUT). The shipped config is safe (arq default `max_jobs=10` → ≥9 slots for the enqueued runs), but the constraint is documented NOWHERE in the repo — searched docs/, RUNBOOK, code comments (only the generic "bounds the cron job's worker-slot occupancy" at `ingest.py:239`); the dispatch brief's claim that it is "documented" is not borne out by the tree. A future `max_jobs=1`/`2` tweak would silently break scheduled ingestion. (Interacts with F-18-02: the real occupancy bound today is the 300s arq kill, not 900s.) | One comment line in WorkerSettings + one RUNBOOK sentence ("keep the worker's `max_jobs` ≥ 2 — the waiting ingestion cron occupies one slot"), or pin `max_jobs=10` explicitly in WorkerSettings so the assumption is visible and changeable deliberately. |
| F-18-05 | Minor (cosmetic) | `backend/tests/test_ops_status_script.py:427`, `:746-747` | Stale message text: both count-pin assertions still read "all six signals must still report" while asserting `len(verdicts) == len(SIGNALS)` = 7 (and the comment at `:746` says "all six signal lines"). The assertions themselves were correctly STRENGTHENED (dynamic `len(SIGNALS)`; red-phase reproduction proves they demanded the new signal honestly — §Red honesty), so this is text-only. | Update the two messages (and comment) to "seven". Trivial; fold with any later touch of the file. |
| F-18-06 | Minor (docs) | `docs/RUNBOOK.md:435-476` (Daily check & monitoring + Daily ingest check sections) | KI-029's detection path is not in the operator-facing surface. The residual (a dead WEEKLY-only cron keeps the file fresh via the daily firing → ops-status stays PASS) is honestly recorded in KI-029/TASKS/TEST_RESULTS, and I ratify the residual itself (§Graded trade-offs) — but an operator following the RUNBOOK daily check has no way to know the cross-check ("RunsPage: no recent `mitre_attack` scheduled rows") exists. The RUNBOOK is where the daily-check procedure lives; the residual's mitigation should live there too. | One sentence in the RUNBOOK daily-ingest section: the weekly leg shares the signal (last-writer-wins); if the weekly re-ingest matters (e.g. after an ATT&CK pin bump), cross-check RunsPage for a recent `mitre_attack` scheduled row. |

### Graded trade-offs and deviations (no finding — recorded for PM)

- **F-18-01's failure mode is loud, not silent — but that does not soften the grade.** The
  `except Exception` in `_schedule_connector` converts the AttributeError into failed run rows +
  an `ok=false` status file, so an operator sees daily FAILs (and RunsPage shows four failed rows)
  rather than a silent stall. No data corruption, no orphan queued rows, no arq retry storm (the
  job returns normally; `cron()` defaults `max_tries=1`). Still Critical: the acceptance criterion
  is "job execution proven", the feature's purpose is automated refresh, and the proven path is one
  arq never takes.
- **Dockerfile deviation (chown-before-USER) — RATIFIED, and PROVEN REQUIRED, not merely justified.**
  The implementer flagged it; I reproduced the mechanism end-to-end (§Dockerfile proof): the new
  image's `/ingest-status` is `cti:cti` (10001:10001); a FRESH named volume mounted there inherits
  that ownership and the non-root worker writes successfully; the CONTROL (old `:dev` image, no
  pre-created dir) fails with `Permission denied` — without the deviation the status-file design
  cannot work at all on a fresh host. The ordering (mkdir/chown with NUMERIC ids before
  groupadd/useradd/USER) is correct. Residual risk: none identified — the proof is the mechanism.
  Note for deployment: the dev stack runs the OLD image (no `/ingest-status`), so P9-07 goes live
  only after a worker rebuild — see §PM must-weigh.
- **Cadence vs ADR — CORRECT OVERRIDE, verified.** ADR-028 d5: "ATT&CK weekly re-ingest of the
  **pinned** version — version bumps remain a manual ADR-level decision (ADR-015)"; TASKS row
  P9-07: "ATT&CK weekly re-ingest of the PINNED version". The dispatch brief's "daily" was
  overridden by the implementer to weekly-Monday-04:30-UTC (module constants, cadence changes
  ADR-level) — the registration matches the ADR, not the brief, and the ADR-015 boundary is
  documented in the module docstring, settings comment, and RUNBOOK. The unit pin asserts
  `(weekday, hour, minute) == (0, 4, 30)` for the weekly leg and `(hour, minute, weekday) ==
  (4, 0, None)` for the daily (every-day) leg. Correct call; recorded as a disposition already.
- **TAXII/MISP asymmetry — DELIBERATE and documented, not an oversight.** TAXII is deliberately
  absent from the registry ("a client foundation … with no collect() semantics, not a scheduled
  connector" — `registry.py:6-7`), so the TAXII leg writes no `collection_run` row and reports its
  object count on the status surface — documented identically in three places (registry docstring,
  `_run_taxii_leg` docstring, `.env.example`). MISP IS a registry connector (`_misp_factory`,
  URL+API-key contract — the same env-first gate `misp_configured()` mirrors) and gets full run
  rows. The default-off pin has teeth: the fake factory appends on construction, and the enabled-
  leg test asserts `constructed == ["https://taxii.example.org/api"]` — the off-leg's empty list is
  a real assertion, not a vacuous one. When enabled, the leg runs through `_Fetcher(BaseConnector)`
  — the SSRF-guarded production transport — with `validate_stix_bundle` on the payload.
- **Red honesty — EXACTLY reproduced.** I re-ran the red phase (red test file + pre-P9-07 script):
  **14 failed, 22 passed** — matching `d29aaad`'s claim precisely. The 14 = the 8 new tests + 6
  existing cases (3 pin tests, one ×4 parametrised: `test_malformed_status_file_is_fail_not_crash`,
  `test_verdict_lines_are_greppable_and_summary_matches`,
  `test_disk_knob_leading_zero_rejected_not_crash[08/09/018/010]`). The pins use dynamic
  `len(SIGNALS)`/`set(SIGNALS)` — they were strengthened (now demand 7 signals), never weakened.
  `d29aaad` is test-only (+1182, three test files) — TDD order verified via `git show --stat`.
- **KI-029 disposition — ACCEPTED as recorded residual (I concur with the orchestrator), with
  F-18-06 attached.** The one-signal-both-crons residual (last-writer-wins; a dead weekly-only cron
  invisible on ops-status) is honest, scoped, and bounded: data impact ≈ zero while the ATT&CK pin
  is unchanged (version bumps are a manual ADR-level act per ADR-015, so a silently-dead weekly
  cron delays nothing actionable until a deliberate bump — and the bump's author will look for the
  new version). The clean fix (per-leg signal) is recorded as a follow-up, consistent with ADR-028
  d4's honest monitoring scope. The sharper edge — a weekly-leg FAILURE on Monday masked by
  Tuesday's daily PASS — is documented ("last writer wins") and detectable via RunsPage/logs. I
  challenge nothing in the disposition itself; F-18-06 only asks the RUNBOOK to carry the
  cross-check where operators will read it.
- **Gate fixes `b44fcb7` — verified no behaviour change.** The diff is `%`-format → f-string
  (byte-identical payload — confirmed by the unit byte-shape tests re-running green), the ctx
  annotation change (which F-18-01 shows codifies a FALSE premise — the annotation change itself is
  type-correct, the docstring rationale is not), import/format fixes. 51 unit + 13 integration
  re-ran green under it.
- **`usage()` range 2,60p → 2,66p** — line 66 is still a header comment; the output truncates
  mid-header exactly as before (the DISK-HEADROOM/SECURITY/POSIX notes were never in usage).
  Cosmetic-consistent, no finding.
- **OPS_INGEST_VOLUME is a string knob** (volume name, used only quoted in `docker volume inspect`)
  — no arithmetic, so KI-021's leading-zero class does not apply. Correctly assessed by the
  implementer.

### Checked and found sound (no finding)

- **Status-file contract vs the reader (brief item 4):** `write_ingest_status` mirrors the P8-08
  producer byte shape exactly (one-line `{"ok": …, "ts": "…Z", "detail": "…"}` + newline,
  `json_safe` stripping quotes/backslashes/control/non-ASCII, 300-char bound, atomic
  tmp→`os.replace`, no staging leftover) — the unit byte-shape regex is the reader's own
  first-line anchor. Six-class attack battery (§Attack battery) through the REAL script: 5KB
  nasty detail → 357-byte parseable line; buried `"ok": true` inside an `ok=false` detail → FAIL
  (F-05-04 anchoring holds on the new leg); empty detail → PASS; directory-where-file → FAIL;
  stale → FAIL; shared-window knob-flip → PASS. Publish failure warns but never kills the job
  (unit: helper raises; integration: unwritable dir → legs still run, job reports outcome — F-08
  lesson pinned on both sides).
- **Dead-cron semantics (brief item 2):** stale beyond the window FAILs (not WARNs) with the detail
  echoed; `ok=false` FAILs; absent WARNs "not configured/running" and NEVER fails the exit code
  (WARN-only run exits 0 — pinned both in the suite and live); the freshness window is the SHARED
  `OPS_FRESHNESS_SECONDS` — proven by the 96h knob-flip turning the same 3d14h-old file from FAIL
  to PASS (§Attack battery). No divergent window exists.
- **UTC-08 discipline (brief item 5):** all 8 new ops-status tests scope every producer-detail
  assertion to the verdict line via `_verdict_line()` (the ddd15fa flake class); no whole-stdout
  substring assertions on numeric/hour-colliding tokens; the stale test asserts only the scoped
  "stale" token. No 08:xx-UTC collision surface.
- **Job mechanics (brief item 8) except F-18-02/04:** enqueue failure marks the row failed
  IMMEDIATELY (no orphan queued rows — code + integration test + probe); advisory-lock dedup
  mirrors `runs_service.trigger` exactly (same `pg_advisory_xact_lock(hashtext(:c))` + active-run
  check; cron adapts the manual 409 to "skipped(active run)" — sound: the data is being refreshed
  anyway); `INGEST_ENABLED=false` → no-op, NO status file (WARN posture); the gate is read at
  invocation (registered set deterministic — unit pin + disabled test); wait loop is
  deadline-bounded in the job's own terms (integration: 2s deadline → TIMEOUT token, elapsed <30s)
  — see F-18-02 for the arq-layer cap that sits above it. `records_ingested` is
  `NOT NULL DEFAULT 0` (migration 0005) so `_await_runs`' `int()` is NULL-safe.
- **Delta detection (brief item 10):** `_SNAPSHOT_SQL` selects exactly the five columns the
  connector's version-guarded upsert rewrites (`mitre_attack.py:150-165` — name/description/
  stix_version/deprecated/tactics; platforms/source_name/collected_at are SET but not guarded, and
  a platforms-only change is not persisted, so nothing is missed); the integration test proves
  `delta=+1 new ~1 changed` on a modified bundle and `+0/~0` on idempotent re-ingest with zero
  duplicate catalog rows (ADR-015 contract as a number).
- **Heartbeat (brief item 11):** the test checks the SAME key ops-status reads
  (`arq:queue:health-check` — script `HEALTH_KEY`, compose worker healthcheck, and the test all
  agree) and has teeth: neutering arq's `record_health` via a scratch plugin makes it FAIL
  (§Teeth check). The PM's caveat is handled honestly — `INGEST_ENABLED=false` neutralises a cron
  that coincides with the test window; the claim "heartbeat-green with all crons REGISTERED" is
  accurate (arq's `record_health` runs every main-loop iteration, independent of cron firing).
  Test-only arq deprecation noise (`worker.close()` → "use aclose()") noted, not a finding (0.28.0
  has no `aclose`; `close()` works).
- **ops-status.sh additive discipline (brief item 12):** the diff touches ONLY additions —
  `read_status_file`/`leg_verdict` (QA-17-hardened), disk/cert/heartbeat/healthz verdicts are
  byte-untouched; `read_ingest_status_file`/`ingest_verdict` are deliberate parallels carrying the
  same three-step read + exit-code discipline (42 absent / 43 directory / other = error) + the
  first-line anchored-ok check. SIGNALS 6→7; count-pins dynamic (F-18-05 is text-only).
- **compose/Dockerfile additive discipline (brief item 13):** worker volume + env passthroughs are
  additive; the worker is base stack (no profile) — the compose-run fallback works against it
  (proven live, §Live dev-stack check); plain `docker compose up` unaffected (empty volume → WARN
  until first firing); `docker compose config -q` green for base + test + prod overlays;
  migrate/backups/offhost profiles untouched.
- **cti_worker grants cover the cron's INSERT:** `grant_statements()` gives ALL_ROLES (incl.
  `cti_worker`) `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES` (`db_roles.py:171-177`) — the
  queued-row INSERT is covered even though the manual path inserts as `cti_api`; the worker's
  UPDATE surface on `collection_run` is already P8-07-proven. No privilege gap behind F-18-01.
- **Test-strategy layer:** TEST_STRATEGY.md is layer-based by design; the Workers/jobs layer's
  requirements (idempotency, bounded waits, partial-failure independence, status reflecting real
  progress) all have suite coverage — F-18-01/F-18-02 are execution gaps in the new code, not
  strategy gaps. Coverage floors unchanged (85/75/80 per the 3d1fa71 doc-pass note; `make ci`'s
  coverage-gate target untouched by this wave).

## Probe 1 — the ctx seam (brief item 7): arq passes a DICT, and the crons break

The brief asked me to verify "the pool IS what's passed". **It is not.** Source truth (arq 0.28.0,
the version in the venv): `run_cron` (`worker.py:754-767`) ENQUEUES the cron as a normal job;
`run_job` computes `ctx = {**self.ctx, **job_ctx}` (`:582`) — a dict — and calls
`function.coroutine(ctx, ...)` (`:595`); the pool is nested at `self.ctx['redis'] = self.pool`
(`:361`). The `WorkerCoroutine` protocol's `ctx: dict` annotation (`typing.py`) matches the
runtime; it is not stale.

Live probe (real arq Worker against the test Redis, scratch script in the approved temp dir,
removed afterwards):

```
PART 1 — what arq 0.28.0 passes as ctx to a CRON coroutine
ctx type received by the cron coroutine: dict
ctx keys: ['enqueue_time', 'job_id', 'job_try', 'redis', 'score']
VERDICT part 1: arq passes a dict, NOT an ArqRedis pool

PART 2 — scheduled_ingest under the real arq ctx shape
CONTROL  scheduled_ingest(None)              -> 'scheduled-ingest:ok'
CONTROL  collection_run rows: [('cisa_advisories', 'success'), ('cisa_kev', 'success'),
         ('epss', 'success'), ('nvd', 'success')]
ATTACK   scheduled_ingest(<arq ctx dict>)    -> 'scheduled-ingest:failed'
ATTACK   row cisa_advisories: status=failed error_summary="Enqueue failed: AttributeError:
         'dict' object has no attribute 'enqueue_job'"        (×4 connectors, identical)
ATTACK   status file: {"ok": false, "ts": "2026-12-17T14:13:39Z", "detail": "daily:
         cisa_kev=FAILED(enqueue failed) cisa_advisories=FAILED(enqueue failed)
         nvd=FAILED(enqueue failed) epss=FAILED(enqueue failed) misp=skipped(not configured)
         taxii=off"}
ATTACK   scheduled_ingest_attack(<arq dict>) -> 'scheduled-ingest-attack:failed'
ATTACK   status file now: {"ok": false, ..., "detail": "weekly: mitre_attack=FAILED(enqueue failed)"}
```

The CONTROL leg proves the job logic itself is sound when the queue seam receives what the tests
give it (`None` → lazy client, or a real `ArqRedis`). The ATTACK leg — the exact dict shape arq
hands cron coroutines — is the production reality: every firing fails every leg. Scratch DB
dropped, Redis db 11 flushed by the probe itself. → **F-18-01 (Critical).**

## Probe 2 — the job-timeout ceiling (found during item-8 review)

`RUN_TIMEOUT_SECONDS = 900` vs arq's default `job_timeout = 300` (`worker.py:204`), with
`cron(timeout=None)` (`cron.py:141`) and no `job_timeout` in WorkerSettings. Live probe (real
arq Worker, `job_timeout=1`, run_at_startup cron whose coroutine sleeps 3s):

```
marker written (job completed): False
coroutine saw CancelledError:   True
jobs_failed=1 jobs_complete=0
VERDICT: cron job with runtime > job_timeout was KILLED by arq
```

The kill lands inside `_await_runs`' sleep → `finally` disposes → **no status publish for that
firing** → the previous day's `ok=true` file keeps PASSing until it ages past 48h (stale FAIL).
The `TIMEOUT(...)` token is production-unreachable; the integration test cannot see this class
(it patches `RUN_TIMEOUT_SECONDS` and calls the job directly, bypassing arq's `run_job` timeout).
→ **F-18-02 (Major).**

## Attack battery — producer→reader status-file contract (brief item 4)

Real `write_ingest_status` writes, real `scripts/ops-status.sh` reads (via `OPS_STATUS_DIR`),
six classes — all behaved (scratch dir in the approved temp dir, removed):

| Case | Input | Verdict line | Correct? |
|---|---|---|---|
| nasty_5k | ok=true, detail = quotes+backslash+newline+tab+bell+`é中😀`+5000×x | file 357 bytes, one line → `ingest-status PASS` | ✓ stripped+bounded, parseable |
| buried_ok_true | ok=false, detail contains literal `{"ok": true, "ts": "2099-…", "detail": "fake"}` | `FAIL last ingest run NOT ok — daily: cisa_kev=FAILED(boom) fake token {ok: true, …} end` | ✓ anchored-ok held; echo bounded (quotes stripped at write) |
| empty_detail | ok=true, detail="" | `PASS` | ✓ |
| directory | a DIRECTORY named last-ingest-status.json | `FAIL cannot read … (docker/volume read failed…)` | ✓ F-05-04(1) discipline on the new leg |
| stale | ok=true, ts 3d14h old (default 48h window) | `FAIL … stale — ts=… is 3d14h old, beyond the 48h window (dead cron or ingestion stopped)` | ✓ dead-cron semantics |
| stale+96h-window | same file, `OPS_FRESHNESS_SECONDS=345600` | `PASS last ingest ok — … (3d14h old)` | ✓ SHARED knob proven — no divergent window |

(Script exit was 1 in every row from the REAL disk-headroom FAIL on this machine — 7% free, the
documented live condition the suite's stub harness exists to neutralise; the ingest-status verdict
lines are what the battery grades, and the summary aggregation is suite-pinned.)

## Mutation battery — read-path pin (brief item 1)

- **Script-side rename** (`threatactors_ingest-status` → `…-RENAMED` in ops-status.sh only):
  `test_ingest_read_path_source_pins` FAILS (exit 1) — the pin catches the drift it exists for;
  restored → passes (exit 0); tree verified clean.
- **Compose-side rename** (volume `ingest-status:` → `ingest-RENAMED:` + mount line in
  docker-compose.yml only): all 36 ops-status tests PASS (exit 0) — compose-side drift is
  unpinned (→ F-18-03). Functional note: a volume-NAME drift degrades gracefully (fast path misses
  → compose-run fallback reads via the service definition regardless of the volume name), but a
  removed MOUNT would mask a healthy ingest as WARN-absent. Restored; tree verified clean.
- **Compose-run fallback vs the BASE-stack worker** (brief item 1, second half): proven LIVE —
  the dev-stack run below read through `docker compose run --rm --no-deps worker` with the worker
  being base stack (no profile), old image included; the one-off container ran `sh -c` (no
  ENTRYPOINT in the Dockerfile) as uid 10001 and exited 42 on the empty volume → WARN absent.

## Teeth check — heartbeat test (brief item 11)

Scratch pytest plugin (temp dir, removed) replacing `arq.worker.Worker.record_health` with a
no-op:

```
WITH neutered heartbeat:  test_worker_heartbeat_green_with_ingest_crons_registered  → 1 failed (exit 1)
WITHOUT plugin:           same test                                                 → 1 passed (exit 0)
```

The assertion fails when the heartbeat is dead — teeth confirmed. Key identity:
`arq:queue:health-check` in the test == script `HEALTH_KEY` (ops-status.sh:141) == compose worker
healthcheck probe.

## Dockerfile proof — named-volume ownership (brief item 3)

Built the CURRENT Dockerfile under a scratch tag (deps layers cache-hit; the `:dev` tag and the
running stack untouched):

```
(1) image dir:      drwxr-xr-x 2 cti cti /ingest-status   (uid=10001(cti) gid=10001(cti))
(2) fresh volume + new image, run as -u 10001:10001:  WRITE_OK — mountpoint owner 10001:10001
(3) CONTROL — fresh volume + OLD :dev image (no pre-created dir), -u 10001:10001:
    touch: cannot touch '/ingest-status/probe': Permission denied   (exit 1)
```

The mechanism is exactly as claimed: an empty named volume takes the image directory's ownership
on first use; without the chown-before-USER deviation the non-root worker could NOT write (3) —
the deviation is REQUIRED, not merely justified. Scratch image `threatactors-backend:qa18` and
volumes `qa18-vol-new`/`qa18-vol-old` removed afterwards; `docker images` shows only the
pre-existing `dev`/`clone-test` tags.

## Evidence (commands I executed, on this machine, 2026-12-17)

Regression tiers (KI-018: pipestatus for piped runs; counts are the ACTUAL re-runs):

| Command | Result | Exit |
|---|---|---|
| `backend: pytest -q -m "not integration" --cov=app` | **217 passed**, 665 deselected (25.2s) | 0 |
| `backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest -q -m integration --cov=app` | **665 passed**, 217 deselected (166.2s) | 0 |
| `backend: pytest tests/test_scheduled_ingest.py` | 15 passed | 0 |
| `backend: pytest tests/test_scheduled_ingest_worker.py` (test stack) | 13 passed | 0 |
| `backend: pytest tests/test_ops_status_script.py` | 36 passed | 0 |
| `backend: pytest tests/test_authz.py` (test stack) | **323 passed** | 0 |
| `git diff 7f24852..HEAD -- backend/tests/authz_manifest.json backend/app/api/` | empty (no routes, manifest untouched) | 0 |
| `backend: ruff check --no-cache app scripts tests` | All checks passed | 0 |
| `backend: mypy` | Success: no issues found in **86** source files | 0 |
| `backend: bandit -c pyproject.toml -r app -q` | exit 0 (B608/nosec WARNING noise pre-existing, unchanged) | 0 |
| `make worker-smoke` | `arq worker OK: ['noop_ping', 'run_collection']` | 0 |
| `gitleaks detect --log-opts="d29aaad^..b44fcb7"` | 3 commits scanned, no leaks found | 0 |
| `frontend: npx vitest run` | **94 passed** (19 files) | 0 |
| `backend: pytest tests/test_cisa.py::test_kev_live_smoke tests/test_mitre_attack.py::test_live_smoke_pinned_v20_bundle` | 2 passed, 0 skipped (egress OK — brief item 15: the live KEV claim re-executed; the test asserts n>500 against the real catalog + a content pin; the implementer's observed 1850 records is consistent) | 0 |
| `docker compose config -q` (base / +test overlay / +prod overlay) | all valid | 0/0/0 |
| `./scripts/ops-status.sh` (LIVE dev stack) | see below | 1 (real disk FAIL, 7% free) |

Live dev-stack run (brief item 1's live leg; dev stack runs the OLD image — no ingest crons
there, expected per the brief):

```
ingest-status WARN ingest status file absent — ingest not configured/running (opt-in)
worker-heartbeat PASS worker heartbeat present — arq:queue:health-check ttl=2328s
healthz PASS healthz=200 readyz=200
summary: 2 PASS, 4 WARN, 1 FAIL        (exit 1 — the FAIL is disk-headroom, 7% free, live condition)
```

The compose-run fallback worked against the base-stack worker (old image, empty volume → exit 42
→ WARN absent) — correct opt-in semantics pre-rebuild, matching the orchestrator's recorded run.

Red-phase reproduction (red test file + pre-P9-07 script, restored immediately, tree verified
clean): **14 failed, 22 passed** — exact match with `d29aaad`'s claim (breakdown in §Graded
trade-offs).

Probes/attacks: §Probe 1, §Probe 2, §Attack battery, §Mutation battery, §Teeth check,
§Dockerfile proof — all scratch artifacts (script, plugin, status dirs, marker, DB
`threatactors_qa18_probe`, image `threatactors-backend:qa18`, volumes `qa18-vol-*`) removed.

## Cleanup

- Git tree: clean before and after (`git status --short` empty; mutations restored via
  `git checkout --` and re-verified).
- Dev stack: 6 `threatactors-*` containers up and healthy before and after (api/worker/redis/
  postgres + test-postgres/test-redis); the running worker is the OLD image — P9-07 code is NOT
  deployed there (as the brief stated); I rebuilt nothing against `:dev`. The
  `threatactors_ingest-status` volume exists on the host (pre-existing from the orchestrator's
  live check or created by my live run — either way part of the current compose surface; the
  running worker container is unaffected).
- Test stack: up 15432/16379 before and after, untouched.
- Scratch: probe dir, plugin, marker, status dirs, scratch DB, scratch image + volumes — all
  removed (verified: `docker images` only `dev`/`clone-test`; no `qa18*` volumes).

## PM must-weigh

1. **F-18-01 blocks DONE — and it is a test-architecture gap, not just a bug.** The suite proves
   the jobs work when called the way tests call them; arq calls them differently. The remediation
   is small (unwrap `ctx['redis']` or ignore ctx per the `run_collection` precedent + correct the
   docstring + one regression test using the real ctx shape — §Probe 1's attack leg is the
   template), but the PM should require that the red test FAILS against current code before the
   green lands (TDD discipline per AGENTS.md §2), and should note the same class could hide in any
   future job that USES ctx (none do today — verified).
2. **F-18-02 blocks DONE** (Major). Fix options in the findings table; the surgical one is
   `cron(..., timeout=RUN_TIMEOUT_SECONDS + margin)` per cron + a consistency pin. Note the
   ordering: fix F-18-01 first or F-18-02's production relevance cannot even be observed — after
   F-18-01, the jobs enqueue for real, and THEN the 300s ceiling becomes the live failure path.
3. **Deployment operational change:** the dev stack runs the OLD image; P9-07 goes live only after
   `docker compose build worker` + up (the Dockerfile deviation is proven required, §Dockerfile
   proof). After the rebuild, `INGEST_ENABLED` defaults to **true** → the worker starts firing real
   external fetches (CISA/NVD/EPSS daily 04:00 UTC, ATT&CK weekly Monday 04:30 UTC) and writing the
   status file. Test/staging stacks must set `INGEST_ENABLED=false` (documented in .env.example +
   RUNBOOK); production operators should know scheduled egress begins at the rebuild.
4. **KI-029 residual — ratified** (I concur with the orchestrator's disposition; reasoning in
   §Graded trade-offs). The only ask is F-18-06: put the RunsPage cross-check in the RUNBOOK where
   daily-check operators will read it. The residual becomes materially more relevant the moment an
   ATT&CK pin bump happens (the weekly leg is then the version-landing mechanism) — worth a
   roadmap note alongside any future pin bump.
5. **TAXII/MISP asymmetry — no action:** deliberate, documented in three places, default-off with
   a teeth-bearing pin, SSRF-guarded transport when enabled (§Graded trade-offs).
6. **The Dockerfile deviation — no action:** proven REQUIRED (§Dockerfile proof). It stays flagged
   in TEST_RESULTS as the implementer recorded; the proof upgrades "justified" to "mechanism
   demonstrated".

## FINAL VERDICT — P9-07: **REJECT** (one Critical: F-18-01; one Major: F-18-02)

The wave's engineering is otherwise strong — the status-file contract, the read-path discipline,
the dead-cron semantics, the delta detection, the heartbeat proof, the additive compose/Dockerfile
work, and the honest red phase all re-executed clean under independent attack. But the two
blockers are load-bearing: under the real arq runtime the crons cannot enqueue anything
(F-18-01, probe-proven), and even once they can, the 900s wait design is capped at arq's 300s
job timeout with a silent no-publish failure mode (F-18-02, probe-proven). Both fixes are small;
both need their red tests to fail against current code first (AGENTS.md §2). Per the review
procedure: Critical and Major findings block DONE — P9-07 returns to the implementing engineer,
with a scoped re-review expected (the Minors can fold with the remediation or land after, per PM
discretion).

---

# Scoped re-review (remediation) — 2026-12-18

Same independent reviewer, fresh session (this doc is the complete record of review 18; I
produced none of the remediation). Scope: the 8 remediation commits `43d9c39..9a2d2f9` + the
orchestrator doc-fold `ec51d4f`, verified against my 18 findings above. Everything below was
re-executed by me on this machine — red-phase reproductions in a scratch worktree, my OWN
independent real-arq probe (not the implementer's tests), mutation batteries, the full
regression surface. Pinned to `ec51d4f` (branch `main`, tree clean before and after; dev + test
stacks left exactly as found; all scratch artifacts removed — §Re-review cleanup).

**Doc choice:** appended here rather than a separate `18b` file — review-15/17 precedent, the
finding's full history stays in one document.

## Re-review verdict

| Finding | Original severity | Status | Evidence (re-executed) |
|---|---|---|---|
| F-18-01 arq dict-ctx seam | **Critical** | **CLOSED** | red re-run @2335115 (exact Probe-1 attack-leg class) + green suite + MY independent real-arq probe PART A (§Re-review Probe A) |
| F-18-02 job-timeout ceiling | **Major** | **CLOSED** | red re-run @7d4717e (timeout_s=None pin + silent-cancel kill) + green suite + MY independent kill probe PART B (§Re-review Probe B) + consistency pin read |
| F-18-03 compose-side pin | Minor | **CLOSED** | new pin mutation-proved both directions (§Re-review mutations) |
| F-18-04 slot budget | Minor | **CLOSED** | docstring + explicit `max_jobs=10` pin read (== arq default, worker.py:203 — no behaviour change); RUNBOOK paragraph |
| F-18-05 stale text | Minor | **CLOSED** | diff read: 3 text occurrences, assertions byte-identical (`len(verdicts) == len(SIGNALS)` untouched) |
| F-18-06 RUNBOOK KI-029 | Minor | **CLOSED** | RUNBOOK daily-ingest section read: weekly-leg cross-check present and accurate |

**FINAL VERDICT for P9-07: ACCEPT** (0 open findings; no new findings). The two blockers are
remediated exactly along the lines review 18 prescribed (three-shape ctx resolution incl. the
`ctx['redis']` reuse option (a); per-cron `timeout=` above the internal deadline — the surgical
option, not the global `job_timeout`), and the regression tier I asked for (real-arq ctx shape +
real Worker firing) now exists AND passes under my own independent reproduction.

## 1. TDD order + red honesty — VERIFIED

Chronology via `git log` (oldest first): `2335115` (red, test-only +136) → `1c10338` (green) →
`7d4717e` (red, test-only +109 across two test files) → `e5d81e1` (green) → `6357a42` →
`9badcf0` → `04755cf` → `9a2d2f9` (gate fix) → `ec51d4f` (docs fold). `git show --stat`: both
red commits touch test files only.

**Red re-runs (scratch worktree at each red commit, main-repo venv, test stack 15432/16379):**

- `@2335115` — `test_jobs_under_real_arq_dict_ctx` + `test_cron_fires_under_real_arq_worker_end_to_end`:
  **2 failed, exit 1**. Failure class is verbatim my Probe-1 attack leg: dict-ctx leg →
  `scheduled-ingest:failed` (4× `worker.ingest.enqueue_failed`); real-Worker leg → status
  `ok=false` with detail `daily: cisa_kev=FAILED(enqueue failed) … taxii=off`.
- `@7d4717e` — `test_ingest_cron_timeouts_exceed_internal_deadline` +
  `test_arq_kill_mid_wait_publishes_observable_failure`: **2 failed, exit 1**. Pin fails on
  `assert None is not None` (timeout_s=None, message quotes the 300s-vs-900s mechanism); kill
  test fails with `Failed: the killed firing published no status file — silent cancel` while
  arq logs `1.00s ! cron:scheduled_ingest failed, TimeoutError` inside `_await_runs`
  (ingest.py:291/326) — my Probe-2 silent-cancel class, reproduced.

Red honesty holds: the reds fail for exactly the reasons the findings state, on the pre-fix code.

## 2. Green suites (my runs) + the independent real-arq proof

| Command (backend venv) | Result | Exit |
|---|---|---|
| `pytest tests/test_scheduled_ingest_worker.py` (test stack) | **16 passed** (13 prior + 2 F-18-01 + 1 F-18-02) | 0 |
| `pytest tests/test_scheduled_ingest.py` | **16 passed** (15 prior + 1 timeout pin) | 0 |

**My independent probe** (scratch script, approved temp dir, removed; NOT the implementer's
tests — written from my Probe 1/2 templates; real arq Worker against the TEST stack, scratch DB
`threatactors_qa18b_probe` dropped, Redis db 12 flushed, registry stubbed — zero live egress):

- **PART A (Probe-1 reproduction, fixed code): PASS.** A real `Worker` with a
  `run_at_startup` cron fired through the real runtime (arq log: `→ cron:ctx_probe()` …
  `5.08s ← cron:ctx_probe ● 'scheduled-ingest:ok'`). The ctx the job actually received:
  **`type=dict`, keys `['enqueue_time', 'job_id', 'job_try', 'redis', 'score']`,
  `ctx['redis']` is an `ArqRedis`** — arq's real contract, captured live. All four legs
  enqueued and drained (`← … ● '<connector>:success:7'` ×4); 4 `collection_run` rows
  `success`/`trigger='scheduled'`; status file `ok=true`, detail carries `name=ok(7)` per leg +
  `misp=skipped(not configured)` + `taxii=off`; **`jobs_complete=5, jobs_failed=0`**. The
  headline feature — daily automated refresh through the real runtime — works.
- **PART B (Probe-2 kill reproduction, fixed code): PASS.** Cron registered with `timeout=1`
  vs internal deadline patched to 120s (kill provably lands mid-wait), over a **pre-seeded
  `ok=true` file** (the masking vector): arq killed the firing at **1.01s** (`! cron:scheduled_ingest
  failed, TimeoutError`), and the job's `CancelledError` handler **published `ok=false` with the
  `KILLED(arq job timeout exceeded - firing cancelled mid-wait)` marker, overwriting the seeded
  file** (ts moved 2026-12-17 → now); `jobs_failed=1`. The anti-masking property — a killed
  firing can never leave yesterday's PASS serving — is proven end-to-end.
- Probe exit 0. (Honest note: my first probe attempt carried a port-export bug and briefly
  targeted the DEV stack before I killed it — see §Re-review cleanup for the damage assessment
  and removal; the runs above are the corrected ones against the test stack.)

**The suite's own real-arq proof** (`test_cron_fires_under_real_arq_worker_end_to_end` +
`test_jobs_under_real_arq_dict_ctx`) re-ran green in the 16-test suite above; my probe is the
independent cross-check that neither the suite nor the orchestrator's re-runs could substitute
for. The structural gap review 18 identified (suite only exercises call shapes arq never takes)
is closed: the new tier exercises the real runtime path.

## 3. F-18-02 implementation read — CORRECT, per-cron

`INGEST_CRON_TIMEOUT_MARGIN_SECONDS=300`, `INGEST_CRON_TIMEOUT_SECONDS = RUN_TIMEOUT_SECONDS +
margin = 1200` (ingest.py:96-97); BOTH crons registered with `timeout=INGEST_CRON_TIMEOUT_SECONDS`
(settings.py:72-87) — per-cron, NOT a global `job_timeout` (the surgical option; `run_collection`
keeps the default cap). Both jobs gained `except asyncio.CancelledError` handlers publishing
`ok=false` + `KILLED_MARKER` then re-raising (ingest.py:449-456, :512-516); `finally` still
disposes the engine and closes an owned queue. Layering documented in the module docstring
(internal deadline = reachable observable failure path; arq kill = far-out safety net that still
publishes). The consistency pin (`test_ingest_cron_timeouts_exceed_internal_deadline`) reads the
registered CronJobs' `timeout_s` and asserts not-None AND strictly `> RUN_TIMEOUT_SECONDS` for
both crons — exactly the cross-layer drift guard I asked for; red re-run proved it fails on the
pre-fix code.

## 4. Bandit rename choice — RATIFIED (rename > nosec)

The gate-fix `9a2d2f9` renamed `KILLED_TOKEN` → `KILLED_MARKER` instead of `# nosec`. I ran
bandit myself on scratch files (same `pyproject.toml` config):

| Scratch input | Bandit result |
|---|---|
| `KILLED_TOKEN = "KILLED(arq job timeout exceeded - …)"` (old name) | **B105 fires** — the false positive (bandit matches the `TOKEN` keyword in the variable NAME, not the value) |
| `KILLED_MARKER = "KILLED(arq job timeout exceeded - …)"` (new name) | No issues |
| `DB_PASSWORD = "hunter2-scratch"` (genuine hardcoded password) | **B105 fires — the gate stays armed** |

Plus: bandit on HEAD `app/` exits 0 (only the pre-existing nosec/B608 WARNING-noise baseline
recorded in review 18); no `nosec` anywhere in ingest.py; no `KILLED_TOKEN` residue; the VALUE
is unchanged — the kill test and my PART B probe both assert the same `KILLED(...)` marker the
detail carries. **Ratified:** rename removes the false positive without suppressing anything;
a `nosec` would have (a) blinded that line to future genuine findings and (b) added to the
codebase's existing nosec-noise (bandit's own WARNING output shows the cost). The implementer's
"gate stays armed" claim is proven, not just asserted.

## 5. F-18-03 pin teeth — mutation-proved both directions

- HEAD: `pytest tests/test_ops_status_script.py` → **37 passed, exit 0** (36 prior + the new
  `test_ingest_compose_source_pins`).
- **My mutation (review 18's exact compose-side rename)**: `ingest-status:` volume + the worker
  mount renamed to `ingest-RENAMED:` in docker-compose.yml ONLY → the new pin **FAILS (exit 1)**
  on the volume-declaration assert; the script-side pin `test_ingest_read_path_source_pins`
  still passes in the same run (the two pins are independent — correct). `git checkout --`
  restored → pin passes (exit 0), `git status --short` empty.
- The pin isolates the WORKER service block by regex before asserting the mount (a mount on any
  other service would not be the writer) — sound harness, no stack needed.

## 6. Three-shape ctx resolution — VERIFIED; degrade-branch judgment

`_open_queue(ctx: object | None, settings)` read at HEAD (ingest.py:206-231):

- **(a) arq dict ctx** → `isinstance(ctx, Mapping)` + `isinstance(ctx.get("redis"), ArqRedis)`
  → reuse the worker's pool, `owns=False` (no connection churn). Covered: dict-ctx test,
  real-Worker test, my PART A probe (which also proves the reuse path — the firing succeeded
  through the worker's own pool).
- **(b) None** → lazy `ArqRedis.from_url(settings.redis_url)`, `owns=True` (the proven CONTROL
  path). Covered: every direct-call test.
- **(c) ready ArqRedis** → pass-through, `owns=False`. Covered: `test_wait_deadline_is_bounded_…`
  and `test_enqueue_failure_marks_row_failed_no_orphan_queued` (both call the jobs with a real
  `ArqRedis`).
- **Degrade branch** (dict ctx without a usable pool → warning + fall through to (b)):
  implementer flagged it as untested. **Judgment: ACCEPTABLE, not a finding.** It fails SAFE —
  the fallback target is the fully-proven (b) path, the warning log keeps it observable, and it
  is unreachable under the shipped arq 0.28.0 (`run_job` always nests `self.ctx['redis'] = self.pool`,
  worker.py:361). A test here would pin a hypothetical arq-contract-change behaviour; if arq
  ever changes the contract, degrading to the lazy client is exactly the desired behaviour.
  The `owns`/`finally` cleanup is correct for every shape (only the owned lazy client is closed).

Docstring premise corrected (ingest.py:392-399 now states arq passes a DICT and cites
worker.py:582/:361/:595/:754-767 — matching the runtime; the false "stale annotation" claim is
gone).

## 7. maintain_partitions observation — RATIFIED as observation-only

Re-verified myself: `maintain_partitions(ctx: object | None = None, …)` (jobs.py:24-39) never
touches ctx in its body — safe under the real dict ctx, same analysis as review 18 (it works
because it IGNORES ctx, not because of its annotation). `noop_ping(ctx: ArqRedis)` (settings.py:27)
and `run_collection(ctx: ArqRedis | None, …)` (jobs.py:60) carry misleading annotations (arq
passes a dict) but likewise never use ctx — harmless. **Ratified: observation, future cleanup
candidate** (annotation alignment is a surface change on P8/P1 code; no behaviour to fix). No
escalation.

## 8. F-18-04/05/06 — read and verified

- **F-18-04**: module-docstring "Worker-slot budget" paragraph (ingest.py:36-41) + explicit
  `max_jobs = 10` in WorkerSettings (settings.py:48-53) with the constraint comment. `max_jobs=10`
  equals arq's default (worker.py:203) — **no behaviour change**, the assumption is now visible
  and changeable deliberately. RUNBOOK daily-ingest section carries the operator-facing version.
  *Nuance recorded (not a finding):* the docs say "at max_jobs=1 or 2 … every firing → TIMEOUT"
  — at `=1` that is a guaranteed deadlock (the cron holds the only slot); at `=2` it is
  worst-case starvation (4 legs serialised vs the 900s deadline), not a literal guarantee for
  every firing. Moot at the pinned 10; the actionable constraint (never lower below 2; 10 is the
  safe default) is correct.
- **F-18-05**: diff `9badcf0` — three text occurrences ("six"→"seven": two assertion messages +
  one comment); the assertions themselves (`len(verdicts) == len(SIGNALS)`, the summary check,
  the stderr check) are byte-identical. No weakening.
- **F-18-06**: RUNBOOK daily-ingest section now carries the weekly-leg cross-check: last-writer-wins
  shared signal, a dead weekly-only cron is INVISIBLE on ops-status, and the operator action —
  cross-check RunsPage for a recent `mitre_attack` row with `trigger='scheduled'` (expected
  Monday 04:30 UTC); absence beyond the window = weekly leg dead. Accurate, in the right place
  (where daily-check operators read), consistent with the KI-029 disposition.

## 9. KI-029 concurrence — STANDS

My review-18 concurrence with the orchestrator's disposition (accepted residual, per-leg signal
as follow-up) is unchanged; the remediation does not touch the one-signal-both-crons design. The
RUNBOOK cross-check (F-18-06) was the only ask attached to it, and it is now delivered — the
fold closes it. The residual becomes materially more relevant at the next ATT&CK pin bump
(ADR-015 manual act), where the weekly leg is the version-landing mechanism — the RUNBOOK now
tells the operator exactly that.

## 10. Regressions — all my runs, all green (KI-018: pipestatus for piped runs)

| Command | Result | Exit |
|---|---|---|
| `backend: pytest -q -m "not integration" --cov=app` | **219 passed**, 668 deselected (24.8s) | 0 |
| `backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest -q -m integration --cov=app` | **668 passed**, 219 deselected (168.0s) | 0 |
| `backend: pytest tests/test_authz.py` (test stack) | **323 passed** | 0 |
| `backend: pytest tests/test_ops_status_script.py` | **37 passed** | 0 |
| `backend: ruff check --no-cache app scripts tests` | All checks passed | 0 |
| `backend: mypy` | Success: no issues found in **86** source files | 0 |
| `backend: bandit -c pyproject.toml -r app -q` | exit 0 (pre-existing WARNING-noise baseline unchanged) | 0 |
| `make worker-smoke` | `arq worker OK: ['noop_ping', 'run_collection']` | 0 |
| `frontend: npx vitest run` | **94 passed** (19 files) | 0 |
| `gitleaks detect --log-opts="43d9c39..HEAD"` | 9 commits scanned, no leaks found | 0 |

Counts match the expected remediation deltas exactly: unit 217→**219** (+timeout pin, +compose
pin), integration 665→**668** (+dict-ctx, +real-Worker e2e, +kill test), authz 323 (no routes
added — manifest untouched), ops-status 36→**37**, frontend 94. No coverage regressions observed
(integration TOTAL 91%; the coverage-gate target is untouched by this wave).

## Re-review Probe A/B — independent reproduction detail (for the record)

Probe script: standalone (not pytest), test stack only (fail-fast port asserts added after my
first attempt mis-targeted the dev stack — see cleanup), scratch DB dropped + Redis db 12
flushed afterwards, registry stubbed with minimal duck-typed connectors (`name` + `collect()` —
the `run_connector` contract), zero live egress. PART A asserts: ctx type/keys/pool-type captured
live, 4 rows success+scheduled, status ok=true with per-leg tokens, jobs_failed=0. PART B asserts:
kill at ~1s mid-wait (internal deadline 120s), status file OVERWRITTEN from the pre-seeded ok=true
(ts changed, ok=false, KILLED marker), jobs_failed=1. Both PASS, probe exit 0. One probe-side
timing note: arq increments `jobs_failed` slightly AFTER the job's CancelledError handler
publishes (the job's `finally` dispose runs first) — the implementer's kill test correctly does
NOT assert the counter (it asserts the observable status file); my probe polls for it.

## Re-review cleanup

- **My own first probe attempt** (before I caught the port-export bug) briefly targeted the DEV
  stack: it created + migrated scratch DB `threatactors_qa18b_probe` on dev postgres and wrote 5
  arq keys (4 results + a heartbeat) to dev redis **db 12** (an unused db). Damage assessment +
  removal: scratch DB dropped (dev postgres now: postgres/threatactors/template1/template0 only);
  dev redis db 12 flushed to 0 (the 5 keys were all my probe's); dev redis **db 0** (the real
  queue) untouched throughout — its single pre-existing key is the dev worker's heartbeat; the
  dev stack's real `threatactors` database was never connected to (the probe's DATABASE_URL
  pointed at the scratch DB). No containers rebuilt or restarted; the dev worker still runs the
  OLD image, as found. The corrected probe ran against the test stack only (fail-fast port
  asserts now in the script).
- Git tree clean before and after (`git status --short` empty); compose mutation restored via
  `git checkout --` and re-verified.
- Scratch worktree (`qa18b-red2335115`) removed (`git worktree list` shows main only); probe
  dir, bandit scratch dir, status dirs, run logs — all removed; no scratch images or volumes
  created this session.
- Test stack up 15432/16379 before and after, untouched; dev stack 6 containers up and healthy
  before and after.

## PM must-weigh (re-review additions — supersedes nothing in the original list; item 3 there still stands)

1. **Deployment operational change (unchanged, still the headline):** the dev stack runs the OLD
   image; P9-07 goes live only after `docker compose build worker` + up. After the rebuild,
   `INGEST_ENABLED` defaults to **true** → real daily external egress begins (CISA/NVD/EPSS daily
   04:00 UTC, ATT&CK weekly Monday 04:30 UTC) and the status file starts publishing. Test/staging
   must set `INGEST_ENABLED=false` (documented). Deployment is a go-live decision — not made here.
2. **The `max_jobs` constraint is now explicit** (`WorkerSettings.max_jobs = 10`, == arq default,
   RUNBOOK-documented). Any future change must keep it ≥ 2; below that the waiting cron starves
   its own legs. No action needed — recorded so the next person touching WorkerSettings sees it.
3. **The untested degrade branch** (dict ctx without a usable pool → lazy-client fallback +
   warning): graded ACCEPTABLE this re-review (§6) — fails safe to a proven path. Recorded here
   so the PM weighs it knowingly; if it is ever exercised in production, the warning log
   `worker.ingest.arq_ctx_without_pool` is the signal.
4. **maintain_partitions/noop_ping/run_collection ctx annotations** — observation-only cleanup
   candidate (§7), no action this wave.

## Re-review FINAL VERDICT — P9-07: **ACCEPT**

All 18 review-18 findings are closed with reproduced evidence; the two blockers (F-18-01
Critical, F-18-02 Major) are remediated along the prescribed lines and proven independently —
my own real-arq probe shows the crons now fire correctly through the real runtime (dict ctx
resolved, legs enqueued and drained, ok=true, jobs_failed=0) and that an arq-killed firing now
publishes an observable ok=false KILLED status instead of dying silently. The regression surface
is fully green at the expected counts. No new findings; the judgment calls (bandit rename,
degrade branch, maintain_partitions) are ratified in §4/§6/§7. P9-07 proceeds to PM acceptance;
the deployment decision (worker rebuild → scheduled egress begins) remains a go-live act per
§PM must-weigh 1.
