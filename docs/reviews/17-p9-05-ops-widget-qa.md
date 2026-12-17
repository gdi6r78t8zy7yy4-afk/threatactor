# Phase 9 QA review 17 — P9-05 wave: ops-status tooling + admin endpoint + widget + catalogue seed (2026-12-17)

Independent review by the qa-security-engineer subagent (ADR-027 pipeline, sequential dispatch).
I did not produce any of the work under review. Every load-bearing claim was re-executed myself —
the three red→green chains, all 31 new backend tests, the authz gate (323), the full unit +
integration tiers, the frontend suite (94/94), every gate (ruff/mypy/bandit/oxlint/tsc/build/
gitleaks), the live endpoint authz matrix on the dev stack, a six-class anti-masking battery
against a SCRATCH compose project (never the dev volume) plus a mutation test of the pin, an
end-to-end never-500 attack battery, the migration 0026 round-trip on a scratch DB, and the
bundle-delta claim via a baseline worktree build. Commands and raw results (with exit
codes, per KI-018 — pipestatus for piped runs) are in §Evidence. Review pinned to `b83bef0`
(branch `main`, clean tree before and after; dev + test stacks left exactly as found, all scratch
artifacts removed).

Commits under review:

- **P9-05** red `fdc7b82` (test-only: 31-test suites + authz manifest row, +1037) → green
  `7545f47` (`scripts/ops-status.sh` 384 lines, `backend/app/api/v1/ops.py`,
  `backend/app/schemas/ops.py`, router registration, config knobs, additive compose
  `backup-dumps:/dumps:ro` on api, `.env.example`) → orchestrator doc fold `de2bd08`
  (RUNBOOK daily-check + endpoint sections, Makefile `ops-status` target, TEST_RESULTS, TASKS).
- **P9-05b** red `8b0570f` (test-only: widget contract + refresh pin + queryKeys red, +368) →
  green `19e7b0e` (`frontend/src/api/ops.ts`, queryKeys, `widgets/BackupStatusWidget.tsx`,
  `widgets/backupStatusRefresh.ts`, DashboardPage registration + ADMIN_ONLY_WIDGET_KEYS +
  pinned-card stopgap) — backend untouched, as claimed.
- **Catalogue seed** (orchestrator inline): red `ed5c542` (test-only: dashboard seed test, +18) →
  green `d6bf74a` (migration `0026_backup_status_widget`, +41) → doc fold `b83bef0`
  (RUNBOOK widget section, KI-028, TEST_RESULTS, TASKS).

Acceptance: docs/TASKS.md row P9-05 · context: ADR-028 d4 (manual-check posture), KI-028 filed by
this wave, KI-021 discipline (leading-zero knobs) · PM hard requirement: BOTH status files
surfaced, independently.

## Verdict

| Task | Verdict | Findings |
|---|---|---|
| P9-05 (script + endpoint) | **REJECT** | F-05-01 (Major); F-05-02, F-05-03, F-05-04, F-05-05 (Minor) |
| P9-05b (widget) + seed | **ACCEPT_WITH_MINORS** | F-05-06 (Minor, test gap); KI-028 residual ratified |

**Stated plainly: one Major finding blocks DONE — F-05-01, `OPS_DISK_MIN_FREE_PCT` has no
leading-zero guard and crashes the script mid-summary (or silently misparses the threshold) on a
plausible operator typo.** This is the exact hazard class KI-021 exists for, the script's own
header and this wave's docs explicitly claim the KI-021 discipline was applied to it, and the repo
treated the same class as TDD-blocking in `51ff818`. The fix is one line + one pinning test; the
remediation path is in the findings table. Everything else in the wave held: the anti-masking
contract survived the three docker/volume failure classes and the mutation pin (two tampered-input
edges and the knob crash are the exceptions — F-05-01/F-05-04), the never-500 contract held for
every suite-pinned failure class (deep-nesting + unbounded-read are the two holes — F-05-02/03),
and the authz matrix, role-gating, XSS posture, migration and every claimed test count re-executed
clean. The PM items to weigh are in §PM must-weigh.

## Findings

| ID | Severity | File:line | Issue | Suggested fix |
|---|---|---|---|---|
| F-05-01 | **Major** | `scripts/ops-status.sh:99-106` (knob validation), crash site `:291` | `OPS_DISK_MIN_FREE_PCT` is the only numeric knob WITHOUT the leading-zero guard (`0*` pattern) that `OPS_FRESHNESS_SECONDS` (`:96`) and `OPS_CERT_MIN_DAYS` (`:110`) have — despite the header (`:87-89`) promising "a typo'd knob must never crash the summary nor silently change a threshold — leading-zero values are rejected like the backup scripts do" and TEST_RESULTS/TASKS claiming KI-021 discipline. Reproduced live (§Attack battery (e)): `08`/`09`/`018` → fatal `value too great for base` at line 291 (`$((100 - OPS_DISK_MIN_FREE_PCT))` parses as OCTAL) — bash aborts the non-interactive shell, the script dies after 2 of 6 signal lines, summary truncated, exit 1 (the daily check loses four signals and the operator cannot tell which); `010` → silently parsed as octal 8, threshold silently changed, verdict line misreports "fails below 010% free" while comparing against 8. The backup scripts' KI-021 pattern (`scheduled-backup.sh:55-63`) rejects exactly this; the ops script claims it and implements it for two of three knobs. | Add the leading-zero rejection to the disk knob's case pattern. Care: `0` is a meaningful value here ("never fail the disk check") unlike the other two knobs — reject `0*` EXCEPT exactly `0` (e.g. `0) ;;` arm before `0*)`), or validate `^[1-9][0-9]*$\|^0$`. Add a KI-021-style pinning test (the suite already has the harness: run with `OPS_DISK_MIN_FREE_PCT=08`, assert no crash, all six signal lines present, warning emitted). Fold before PM acceptance. |
| F-05-02 | Minor | `backend/app/api/v1/ops.py:81-85` (catch), `:82` (`json.loads`) | The never-500 contract has one hole: `json.loads` on deeply-nested JSON raises `RecursionError` (a RuntimeError, NOT caught by `except ValueError`), which unwinds to `unhandled_exception_handler` → **HTTP 500** `internal_error` envelope instead of the contracted 200 `failed` state. Proven end-to-end (§Attack battery (c), scratch DB + ASGI stack): a 200k-deep `[` file → HTTP 500. The `_read_leg` docstring ("NEVER raises: every failure mode … maps to a state") is thereby falsified for this input class. Exploitability is low: the file lives on the platform-owned backup volume (written only by the opt-in backup containers), the endpoint is admin-only, and the failure direction is an error, not false health. | Catch `RecursionError` alongside `ValueError` → `failed` state with the bounded snippet; ideally combine with the F-05-03 size bound (a bounded read removes the deep-nesting vector entirely). Add a suite pin (the suite's malformed-file test is the natural home). |
| F-05-03 | Minor | `backend/app/api/v1/ops.py:67` (unbounded `read_text`), `:97` (unbounded detail passthrough) | No size bound on the status-file READ or on the ok-path detail. Proven end-to-end (§Attack battery (d)): a 5 MB `detail` in a valid `ok=true` file → HTTP 200 with the full 5,000,000-char string echoed to the caller; a multi-GB file would load fully into api memory per admin request. The MALFORMED path IS bounded (160-char snippet, `:44/:89` — verified) and the producers cap detail at 300 (`json_safe` `head -c 300`), so only a tampered/corrupt volume triggers this. Same low-exploitability class as F-05-02. | Bound the read (e.g. open + read at most 64 KiB; a file larger than that → `failed` "status file too large (N bytes)"), and/or truncate detail to a bounded length on ALL paths. One small change closes F-05-02's vector too if the bound is applied before parsing. |
| F-05-04 | Minor | `scripts/ops-status.sh:183` + `:207` (`[ -f ]` tests), `:236/:241` (grep-based ok detection) | Two fail-open parsing edges under tampered/corrupt volume input — both reproduced live against the scratch compose project (§Attack battery (d) and (f)); neither is reachable from well-behaved producers (`json_safe` strips ALL quote/backslash chars and caps at 300, so producer output can never hit either): (1) a DIRECTORY named like a status file → `[ -f ]` false → exit 42 → **WARN "absent (opt-in)"** — a broken volume state masked as the benign case; the endpoint reports the same state correctly as `failed` (IsADirectoryError is an OSError) — script/endpoint divergence. (2) A file with `"ok": false` whose `detail` contains the literal token `"ok": true` → the grep at `:241` matches the token inside the string → **PASS "last drill ok"** — a failed leg masked as healthy; the endpoint's JSON parse reports `failed` correctly — divergence. The script's header documents the grep/sed convention as reusing the RUNBOOK hooks' pattern over the producers' FIXED format — the limitation is documented in spirit, but the anti-masking contract wording ("a genuinely broken sidecar never reports WARN instead of FAIL") is violated by (1) and exceeded by (2) (PASS, not even WARN). | Cheapest honest fix: treat `[ -d "$p" ]` as `error` in both read paths (one line each), and anchor the ok-detection to the object's first key (e.g. require the file to START with `{"ok":` after optional whitespace — the producers' printf guarantees that byte-shape) so a token buried in detail cannot match. Alternatively record both edges as a documented limitation in the RUNBOOK/script header with the endpoint as the authoritative surface — PM's call which; the divergence itself is the finding. |
| F-05-05 | Minor (test gap) | `backend/tests/test_ops_backup_status.py` (absent test); code path `backend/app/api/v1/ops.py:106-109` | The null/missing-ts path (`{"ok": true, "ts": null}` → `failed` "no valid UTC ts") is not pinned by any suite test — the suite's fixtures always write a ts. I verified the behaviour by direct invocation (§Evidence, attack 2: state=`failed`) and it is correct, but a refactor of `_parse_ts`/the ts check could regress it with all 12 tests green. Same class as review-16's F-04-01 (behaviour verified manually, pin missing). | Add one suite test: write `{"ok": true, "ts": null, "detail": "x"}` → assert 200 + state `failed` + the copy leg's independence. Trivial with the existing `_write`-style fixtures. |
| F-05-06 | Minor (test gap) | `frontend/tests/backupStatus.test.tsx` (absent test); KI-028 claim | KI-028's hand-crafted-layout claim ("a hand-crafted layout tile for a non-admin could at worst show an empty card — unreachable via the UI") is NOT pinned by any test. The server accepts the injection (PUT layout validates keys against the catalogue only — `dashboard_service.py:60-72`, parameterised, no role check), so a non-admin CAN force the tile into their own layout. I verified the claim holds empirically with a throwaway vitest run (§Attack battery — widget role-gating + XSS, "Force-injection edge", deleted after): the widget's null-render holds, the "Backup Status" heading never appears, and the endpoint is NEVER called (msw counter 0) — the card renders with the raw key as title. The behaviour is correct; the verification loop KI-028 opens is not closed by a pin. | Add the forced-layout test (analyst session + layout GET returning a `backup-status` tile + catalogue listing the key → assert no heading, no fetch). Cheap: reuses `boardFeeds` + a custom layout handler. Optional but recommended alongside KI-028's future-hardening note. |

### Graded trade-offs and deviations (no finding — recorded for PM)

- **KI-028 disposition — RATIFIED (Minor residual, agree with the implementers' judgment).**
  The catalogue has no role column (pre-existing design since migration 0019 — all four original
  widgets are reader-visible); admin-only visibility is client-side (`ADMIN_ONLY_WIDGET_KEYS`
  registry filter + page gate) with the endpoint's 403 as server authority. I verified all three
  layers live in the suite (analyst/reader: no heading, no picker option, zero fetches — msw call
  counters, session-store singleton cleared per test per the actors.test.tsx caveat) and the
  force-injection edge myself (F-05-06 above: empty card, zero fetches). The endpoint remains the
  authority — a non-admin who somehow renders the widget gets 403 and an ErrorView, never data.
  Future hardening (backend catalogue role filter or `min_role` column) is the right long-term
  mechanism and is recorded as such. Not a launch blocker; the residual is honestly documented.
- **GREEN-phase mechanical test fixes (`7545f47`) — verified NOT weakenings.** The endpoint suite
  diff is: `monkeypatch.tmp_path` (a non-existent attribute — a red-phase bug) → the `tmp_path`
  fixture; `timezone.utc` → `UTC`; `copy=` → `copy_leg=` + `by_alias=True` (the schema rename),
  with the wire assertion unchanged (`{"drill","copy","generated_at"}`) and independently confirmed
  end-to-end by the live response (§Evidence). The script suite's `assert "FAIL" not in stdout`
  was STRENGTHENED to verdict-scoped assertions (the old form would have failed on the summary's
  own "0 FAIL" text). The df stub became always-present/deterministic (low|high) — a determinism
  improvement; the real-df path is covered by my live runs (§Evidence, live script run).
- **Integration count 647→648.** TASKS/TEST_RESULTS record 647; my full integration tier run
  gives 648. The +1 is exactly `ed5c542`'s dashboard seed test (added after the orchestrator's
  gate run; the P9-05b row records "dashboard suite 5 passed" which includes it). Consistent,
  not a discrepancy.
- **`copy_leg` attribute + `serialization_alias="copy"`.** The wire shape is the PM-mandated
  `{drill, copy, generated_at}` — confirmed by my live response AND by the suite's HTTP-level
  assertion. The Python-side rename (avoiding BaseModel.copy() shadowing) is documented in the
  schema docstring and the frontend models the wire shape. Sound.
- **Script runs under `set -u` not `set -eu`** — deliberate, documented (`:68-71`): the script's
  job is turning failing probes into verdicts; every fallible command is guarded. The one guard
  that was missing is F-05-01. The design itself is coherent with the sibling scripts' deviation.
- **Endpoint GET not audited; denials audited.** Matches platform convention (audit covers
  state-changing actions). I verified the denial audit LIVE: `authz.denied` row with
  `target_id=/api/v1/ops/backup-status`, `details={"required_roles":["admin"]}` at the exact
  analyst-403 timestamp; no audit row for the admin 200. Consistent with the route docstring.

### Checked and found sound (no finding)

- **TDD order + red honesty**: git log confirms test-only reds precede every green
  (`fdc7b82`→`7545f47`, `8b0570f`→`19e7b0e`, `ed5c542`→`d6bf74a`); all three red commits touch
  only test files (+1037/+368/+18). The claimed red counts are plausible and the greens re-execute
  clean (19+12+5, frontend 94/94).
- **Authz**: route declares `require_roles("admin")`; manifest row correct; the gate exercises the
  route in all 4 role dimensions (collected: `test_matrix_green[GET /api/v1/ops/backup-status[unauth|reader|analyst|admin]]`);
  the coverage test is bidirectional (`routes == declared`) and carries its own proof-of-mechanism
  test. Live matrix: admin 200 / analyst 403 / unauth 401, correct envelopes.
- **Password hygiene**: the script's only redis call is `docker compose exec -T redis redis-cli
  --no-auth-warning ttl arq:queue:health-check` — no password argument anywhere; the container
  carries `REDISCLI_AUTH` via compose env (verified in the running container: count=1); the canary
  test pins source + output; compose redis healthcheck + worker healthcheck use the same no-arg
  pattern; gitleaks on all 8 wave commits: 0 leaks.
- **Shared freshness convention**: script default 172800 + endpoint `ops_freshness_seconds`
  default 172800 (`ge=1`), SAME env knob name, compose passthrough present on the api service,
  both sides pinned by tests (`test_default_window_is_48h_documented_convention` /
  `test_default_dir_and_window_are_the_documented_convention`). No divergent windows.
- **Empirical corrections all verified** (§Evidence): arq key `arq:queue:health-check` from arq
  source (`worker.py:257`, `constants.py:9`) + live TTL present and counting down (2404→2392s,
  psetex `interval+1` at `worker.py:784`); Docker Desktop mountpoint is VM-internal (host `ls`
  fails, exit 1 — the host-side hook genuinely cannot work); compose-run fallback works against
  the profile-gated `backups` service with COMPOSE_PROFILES unset (exit 42 = genuinely absent).
- **XSS path**: detail renders only as React text children (`BackupStatusWidget.tsx:64`); the
  P7-01 grep guard scans all of `src/` for raw-HTML sinks (ran within the 94); the suite's XSS
  test pins verbatim textContent + no `script`/`b` elements + no window flag; the widget test's
  `XSS_DETAIL` carries `<script>`, entities and quotes.
- **Migration 0026**: idempotent (`INSERT 0 0` on re-run, ON CONFLICT DO NOTHING, key is PK —
  proven on scratch DB), downgrade round-trip (row gone → restored), fresh-DB path (scratch DB
  upgraded 0025→0026 cleanly; the dashboard suite's fresh DB serves the row — re-ran green).
- **Role-gating three layers**: page gate (`role === "admin" && !catalogueServesBackupStatus`),
  registry filter (`ADMIN_ONLY_WIDGET_KEYS`), widget `enabled` + null-render — each pinned; the
  "never fires the request" pins genuinely count calls (msw handler pushes into a counter array;
  assertions are `toHaveLength(0)` after waiting for board hydration); session-store singleton
  cleared in `afterEach` (the actors.test.tsx caveat honoured).
- **Bundle delta claim**: baseline worktree build at `741b498` = 2,821,978 bytes; current =
  2,824,072 → **+2,094 bytes ≈ +2.1kB, claim verified exactly**. Build warnings reference only
  node_modules (react-compiler-runtime directive + chunk-size) — pre-existing, dependency-sourced.
- **Disk finding truthful**: `df -P /System/Volumes/Data` → 93% used — the script's FAIL is real;
  the default target resolution correctly picks the DATA volume over `/` (which would have shown a
  misleading 16% used / 84% free); all six signal lines still report under the FAIL (§live run).
- **No leftover users/containers/volumes from the wave or from this review**: dev DB has only
  demo/seed/smoke accounts; my two throwaway live-check users deleted (count 0 after); scratch
  compose project + volume removed; scratch DBs dropped; baseline worktree removed; the dev
  stack's `/dumps` volume verified still EMPTY (all attacks used the scratch volume).

## Attack battery — anti-masking contract (brief item 1) + exit semantics (item 2)

All script attacks ran the REAL script against a SCRATCH compose project
(`/…/T/opencode/qa17`, project `qa17-scratch`, `backups` service on a scratch volume via
`COMPOSE_FILE` override) — never the dev stack's volume. Verdicts grepped from real output;
exit codes via `${pipestatus[1]}` (KI-018).

- **(a) Empty scratch volume** → `drill-status WARN` + `copy-status WARN` (the exit-42 path),
  exit 1 only from the expected disk+heartbeat FAILs (no redis in the scratch compose — correct:
  redis-unreachable FAILs, not masked). **HOLDS.**
- **(b) Garbage file + ok=false file** → `drill-status FAIL … no ok field — malformed`,
  `copy-status FAIL … restic failed` (producer detail surfaces). **HOLDS.**
- **(c) Compose failure (no `backups` service)** → both legs `FAIL cannot read … (docker/volume
  read failed…)` + heartbeat `FAIL redis unreachable`. Docker/infra failures are never masked as
  opt-in-absent. **HOLDS.**
- **(d) Directory named like a status file** → `WARN absent` — **MASKING EDGE** (F-05-04(1));
  the endpoint reports the same state `failed`. Divergence.
- **(e) Knob typos** → `08`/`09`/`018`: **script dies at line 291** after 2 of 6 signal lines
  (F-05-01, Major); `010`: silent octal misparse (F-05-01); `0` on the disk knob: accepted
  (legitimate "never fail" semantics — keep it when fixing); FRESHNESS/CERT knobs: all leading-
  zero/non-numeric/zero/out-of-range values warn + fall back correctly (verified: `0172800`,
  `abc`, `0`, `07`, `101`).
- **(f) Fake `"ok": true` inside an ok=false detail** → `PASS last drill ok` — **MASKING EDGE**
  (F-05-04(2)); unreachable from producer output (json_safe strips quotes).
- **Pin teeth (mutation)**: neutered the script in a scratch tree (map ANY compose-run failure to
  `absent`) → `test_status_file_read_error_via_compose_run_is_fail` FAILS (mutant output:
  "3 PASS, 3 WARN, 0 FAIL", exit 0; test demands FAIL + exit 1). The full mutant suite: exactly
  1 failed / 18 passed — the dedicated pin catches the mutation by design. **The pin has teeth.**
- **Exit semantics both directions, LIVE on the dev stack**: real run → 6 lines, disk FAIL (7%
  free), `exit 1`; `OPS_DISK_MIN_FREE_PCT=0` → 3 PASS/3 WARN/0 FAIL, `exit 0`;
  `OPS_DISK_TARGET=/` → disk PASS (84% free), `exit 0`. WARN never fails; any FAIL ⇒ exit 1.
  **HOLDS both ways.**

## Attack battery — never-500 + authz (brief item 3)

Scratch DB on the TEST cluster (`threatactors_qa17_scratch`, dropped after) + tmp status dir +
real ASGI stack (`raise_app_exceptions=False` to observe the status code):

- **(a) Missing files** → 200, both legs `not-running`, ts null, detail explains the absent
  profile. (Suite-pinned; re-ran green.) **HOLDS.**
- **(b) Unreadable dir** (a FILE where the dir should be) → 200, both legs `failed`.
  (Suite-pinned; re-ran green.) **HOLDS.**
- **(c) Deeply-nested JSON (200k `[`)** → **HTTP 500** `internal_error` envelope — contract
  breach (F-05-02). Full traceback confirms: `ops.py:82 json.loads` → RecursionError →
  `unhandled_exception_handler`.
- **(d) 5 MB detail, ok=true** → HTTP 200, detail echoed in full (5,000,000 chars) — unbounded
  (F-05-03). Malformed-path snippet IS bounded (160 chars, code-verified).
- **(e) null ts / future ts / JSON array** → `failed` / `ok` (negative age, sane) / `failed`.
  All correct; null-ts not suite-pinned (F-05-05).
- **Live authz matrix (dev stack)**: throwaway admin via the P9-06 CLI (password via
  `CTI_CREATE_USER_PASSWORD` env — never a CLI arg) → login 200 → GET 200 with BOTH legs +
  `generated_at`, wire keys exactly `{drill, copy, generated_at}`; throwaway analyst → **403**
  `permission_denied` envelope (+ `authz.denied` audit row with the route as target_id);
  unauth → **401** `authentication_required` envelope. Both throwaway users deleted (verified
  count 0); no p905/p905b leftovers existed before the check.

## Attack battery — widget role-gating + XSS (brief items 7/8)

- **Layer pins re-executed**: the analyst/reader tests assert the heading is absent AND
  `calls.length === 0` (real msw counters, pushed inside the handler) after waiting for full board
  hydration; the "catalogue lists an admin-only key" test additionally asserts the picker omits it.
  Session-store singleton cleared in `afterEach` (leak-proofing per the actors.test.tsx caveat).
  All within my 94/94 run. **HOLDS.**
- **Force-injection edge (KI-028 claim)**: scratch vitest (analyst + hand-crafted layout tile +
  catalogue serving the key) → no "Backup Status" heading, card present at worst with the raw key
  as title, **zero endpoint calls**. The null-render (`role !== "admin" → return null`) holds;
  the `enabled: role === "admin"` gate prevents the fetch even if the component mounts. Claim
  verified; pin missing (F-05-06).
- **XSS**: `XSS_DETAIL` (`<script>…</script> & "quotes" <b>bold</b>`) rendered → textContent
  verbatim, no `script`/`b` elements, no window flag. P7-01 guard scanned all `src/` (including
  the new ops files) within the 94. Backend-side: endpoint detail is bounded only on the
  malformed path (F-05-03) but rendered as text regardless — no XSS vector found; a compromised
  sidecar's payload would render as inert text.

## Migration 0026 evidence (brief item 9)

Scratch DB `threatactors_qa17_mig` on the test cluster (dropped after): `alembic upgrade head`
(0025→0026) → row present (`backup-status|Backup Status`) → `alembic downgrade -1` → **row gone
(count 0)** → `alembic upgrade head` → **row restored** → raw re-INSERT of the migration's exact
statement → `INSERT 0 0`, count stays 1, exit 0 (idempotent, no error). Fresh-DB path: the
dashboard suite's `fresh_database` migrates to head and serves the row — re-ran green (5 passed).
Dev stack confirmed at `0026_backup_status_widget` with the seed row present.

## Evidence (commands I executed, on this machine, 2026-12-17)

Regressions (my runs, echoed exit codes; piped runs use pipestatus or unpiped captures):

```
backend/.venv/bin/python -m pytest tests/test_ops_status_script.py -q
  → 19 passed, exit 0                                        (new suite, unit tier)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 … pytest tests/test_ops_backup_status.py -q
  → 12 passed, exit 0                                        (new suite, integration tier)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 … pytest tests/test_dashboard.py -q
  → 5 passed, exit 0                                         (incl. the 0026 seed test)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 … pytest tests/test_authz.py -q
  → 323 passed, exit 0                                       (authz gate; ops route in 4 dims)
backend: pytest -q -m "not integration" --cov=app
  → 185 passed, exit 0                                       (unit tier; matches claim)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest -q -m integration --cov=app
  → 648 passed, exit 0  (2m23s)                              (integration; 647 claimed + 1 seed test)
backend: ruff check --no-cache app scripts tests   → All checks passed!, exit 0
backend: mypy                          → Success: no issues found in 85 source files, exit 0
backend: bandit -c pyproject.toml -r app -q          → exit 0 (comment-parse warnings only)
frontend: npx vitest run                → 19 files, 94 passed (94), exit 0
frontend: npm run lint (oxlint)         → exit 0
frontend: npx tsc -b                    → exit 0
frontend: npm run build                 → exit 0 (warnings: node_modules-only — pre-existing)
gitleaks git --log-opts="741b498..b83bef0"  → 8 commits scanned, no leaks found, exit 0
bundle delta: baseline worktree @741b498 vite build → 2,821,978 B; current → 2,824,072 B (+2,094 ≈ +2.1kB — claim exact)
```

Live checks (dev stack, left as found):

```
docker inspect threatactors-api-1 → volume threatactors_backup-dumps -> /dumps rw=false   (ro mount)
docker exec threatactors-postgres-1 … SELECT version_num FROM alembic_version → 0026_backup_status_widget
docker exec threatactors-postgres-1 … SELECT email,role FROM users → only demo/seed/smoke (no wave leftovers)
docker exec threatactors-api-1 sh -c 'CTI_CREATE_USER_PASSWORD=… python -m app.cli create-user --email qa-p905-livecheck@acme.example --role admin --clearance GREEN' → exit 0
curl POST /api/v1/auth/login (throwaway admin) → 200
curl GET  /api/v1/ops/backup-status (admin cookie) → 200 {"drill":{state:not-running,…},"copy":{…},"generated_at":…}
curl GET  /api/v1/ops/backup-status (throwaway analyst) → 403 permission_denied envelope
curl GET  /api/v1/ops/backup-status (no cookie) → 401 authentication_required envelope
audit_log → authz.denied | GET | /api/v1/ops/backup-status | {"required_roles": ["admin"]}
DELETE FROM users WHERE email LIKE 'qa-p905%' → 2 rows; count after → 0
./scripts/ops-status.sh → 6 lines: WARN/WARN/FAIL(7% free)/WARN/PASS(ttl=2404s)/PASS; summary 2P/3W/1F; exit 1
df -P /System/Volumes/Data → 93% used (disk finding truthful); df -P / → 16% used (the misleading target the script avoids)
OPS_DISK_MIN_FREE_PCT=0 ./scripts/ops-status.sh → 3P/3W/0F, exit 0
OPS_DISK_TARGET=/ ./scripts/ops-status.sh → disk PASS 84% free, exit 0
OPS_FRESHNESS_SECONDS=0172800|abc|0 / OPS_DISK_MIN_FREE_PCT=abc|101 / OPS_CERT_MIN_DAYS=07 → all warn + fall back
OPS_DISK_MIN_FREE_PCT=08 → line 291 octal crash, 2 of 6 lines, exit 1   (F-05-01)
OPS_DISK_MIN_FREE_PCT=09|018 → same crash; =010 → silent octal-8, misreported message (F-05-01)
docker volume inspect threatactors_backup-dumps → Mountpoint /var/lib/docker/volumes/…/_data; host ls → "No such file or directory", exit 1  (Docker Desktop correction verified)
docker compose run --rm --no-deps backups sh -c '…exit 42…' (COMPOSE_PROFILES unset) → exit 42  (profile-gated fallback works)
docker exec threatactors-redis-1 redis-cli --no-auth-warning ttl arq:queue:health-check → 2392 (was 2404 a minute earlier — refreshing); value = arq stats string
backend/.venv: grep arq source → worker.py:257 health_check_key = queue_name + ':health-check'; constants.py:9; worker.py:784 psetex(interval+1)
docker exec threatactors-api-1 env | grep ^OPS_ → OPS_STATUS_DIR, OPS_FRESHNESS_SECONDS both set (compose passthrough)
docker exec threatactors-api-1 ls /dumps → empty (dev volume untouched by my attacks)
```

Scratch attacks (all artifacts removed after; see §Attack batteries for the matrices):

```
SCRATCH compose project qa17-scratch (backups service on qa17-dumps volume, COMPOSE_FILE override)
  → empty volume: WARN×2; garbage: FAIL; ok=false: FAIL; no-service: FAIL×2+heartbeat FAIL;
    directory-as-file: WARN (edge); fake "ok": true in detail: PASS (edge)
MUTANT (neutered read_status_file in scratch tree) → pin test FAILS (1 failed/18 passed) — teeth proven
SCRATCH DB threatactors_qa17_scratch + ASGI stack:
  deep-nested JSON → HTTP 500 internal_error; 5MB detail → HTTP 200 with 5,000,000-char detail
Direct _read_leg invocations (same tmp-dir harness):
  null ts → state=failed; future ts → state=ok; JSON array → state=failed; 5MB file → ok (0.00s)
SCRATCH frontend vitest (force-injected tile, analyst) → no heading, empty card, 0 calls
SCRATCH DB threatactors_qa17_mig: upgrade head → row; downgrade -1 → gone; upgrade head → restored;
  raw re-INSERT → INSERT 0 0, count 1, exit 0
```

## PM must-weigh

1. **F-05-01 blocks DONE** (the only Major). One-line guard fix + one pinning test; the rest of
   the wave is acceptance-ready. I recommend folding the fix + F-05-02/03/05 (all small, all in
   files this wave touched) in a single remediation pass by the implementing engineer, then a
   re-run of the two new suites + the knob tests before PM acceptance.
2. **F-05-04 is a judgment call for you**: harden the script's two fail-open edges (small), or
   record them as a documented limitation with the endpoint as the authoritative surface (also
   small). Either is defensible given producer guarantees; what is NOT defensible is the current
   state where the script can say PASS/WARN for states the endpoint correctly calls `failed`.
3. **KI-028**: I ratify the Minor-residual disposition (server authority intact, all three client
   layers verified, force-injection edge empirically empty-card + zero-fetch). The future
   backend-role-filter hardening note is the right record. F-05-06 (pin the force-injection edge)
   is optional but cheap.
4. **Operational finding stands**: the dev host's data volume is 93% full (7% free) — the script
   correctly FAILs it and the RUNBOOK daily-check now surfaces it. This is an operator action
   (prune), not a code defect; it will keep failing `ops-status` until addressed, which is the
   signal working as designed.
5. **Honest-limitations record is accurate**: the script suite stubs infrastructure (docker/
   openssl/df) but not logic — my live runs against the real stack closed that gap for the
   real-df/real-redis/real-volume paths; the edge-detection limitation (this compose project only)
   and the missing compose-run timeout guard are recorded in TEST_RESULTS and remain true.

## FINAL VERDICT — P9-05 wave: **REJECT** (one Major: F-05-01)

The wave is strong: both headline contracts survived systematic attack — anti-masking held for
every docker/volume failure class with real teeth on the pin (the exceptions: the F-05-01 knob
crash and the two tampered-input edges), never-500 held for every suite-pinned failure class
(the two holes are F-05-02/03) — the
authz matrix is correct live and audited, the widget's three-layer gating and XSS posture hold,
the migration is idempotent with a clean round-trip, every claimed test count re-executed exactly,
and the empirical corrections (arq key, Docker Desktop hook, REDISCLI_AUTH, bundle delta) all
verified true. But the review rule is the review rule: **F-05-01 is a Major — a reproducible
crash of the deliverable under a plausible operator typo, in direct violation of the script's own
documented contract and the KI-021 discipline this wave claims to have applied.** Production fixes
belong to the implementing engineer; the remediation path is one line of knob validation + one
KI-021-style pinning test (plus the optional Minor folds in §PM must-weigh item 1). Re-review on
the remediation commit will be quick — everything else in this review stands.

---

# Scoped re-review (remediation) — 2026-12-17, same independent reviewer (fresh session)

Choice of record: **appended here, review-15 precedent** — the finding's full history (original
REJECT + remediation verification + final verdict) stays in one document.

Scope: the 7 remediation commits after my REJECT (`7028712`): F-05-01 red `4e76413` → green
`0441cfb`; F-05-04 red `4f93bef` → green `876bf2e`; F-05-02/03(/05) red `df79322` → green
`6fff0d1`; lint `1252ae9`; doc fold `079e5a1`. Pinned at `079e5a1`. Method: re-execute, don't
trust — every red re-run in a worktree AT its red commit, every attack that produced a finding
re-run live (script suite on a real scratch compose project, endpoint attacks on the real
`_read_leg` + suite, knobs on the dev stack), mutation test on the one no-red-phase pin, full
regressions with echoed exit codes (KI-018: pipestatus for piped runs). Implementation and shared
docs read-only to me. All scratch artifacts removed (2 worktrees, scratch compose project +
volumes); dev + test stacks left as found (all healthy, dev `/dumps` verified empty, no users
created this round).

## Commit-chain verification (TDD order + red honesty + scope)

- Chronology verified via git log: `4e76413`→`0441cfb`→`4f93bef`→`876bf2e`→`df79322`→`6fff0d1`→
  `1252ae9`→`079e5a1` — every red precedes its green.
- `git show --stat` on each red: test-only (+83 / +97 / +87, all in the two ops test files).
- `1252ae9` verified formatting-only (one fixture line wrapped into a `payload` var, string
  content identical); `079e5a1` verified docs-only (TASKS.md + TEST_RESULTS.md, caveats stated
  plainly incl. the stub weakness).
- The 7 commits touch ONLY: `scripts/ops-status.sh`, `backend/app/api/v1/ops.py`, the two ops
  test files, `docs/TASKS.md`, `docs/TEST_RESULTS.md`. **No migration change** — 0026/KI-028
  untouched, review-17's round-trip + ratification stands as-is (not re-run, per brief).
- gitleaks on `7028712..HEAD`: no leaks, exit 0.

## Per-finding verdicts

### F-05-01 (Major, `OPS_DISK_MIN_FREE_PCT` leading-zero guard) — **CLOSED**

- **Red re-run at `4e76413`** (worktree, main venv — the test file resolves the script via
  `__file__`, imports no app code): `08`/`09`/`018` fail with `assert 2 == 6` — the script dies
  after 2 of 6 signal lines, the EXACT crash class of my finding (not a different error); `010`
  completes but emits no warning (the silent-octal-misparse class); the zero-legitimate over-fix
  guard passes pre-fix BY DESIGN (it is a guard against the fix breaking `0`, not a red).
- **Green source** (`0441cfb`): case-arm order verified — `0)` (legitimate never-fail, no-op,
  comment records why) PRECEDES `0*)` (KI-021 reject → `warn_default` → 10). Non-numeric arm
  unchanged. Header knob doc updated.
- **Live re-run on the dev stack** (caveat 3 discharged both ways): `=0` → disk PASS "fails below
  0% free", NO warning, exit 0 (legitimate never-fail preserved); `=08`/`=09`/`=018`/`=010`/`=abc`
  → `WARNING — OPS_DISK_MIN_FREE_PCT='…' invalid; using default '10'`, all six signal lines +
  summary, verdict text reports "fails below 10% free" (never the typo'd token), exit 1 (the disk
  FAIL is real — 7% free on the data volume); `=10` → normal, no warning. Default run: six lines +
  summary 2P/3W/1F, exit 1.

### F-05-02 (RecursionError → 500) — **CLOSED**

- **Red re-run at `df79322`**: `test_deeply_nested_json_is_failed_not_500` fails pre-fix with
  `RecursionError: maximum recursion depth exceeded while decoding a JSON array` — the exact
  F-05-02 class at the parse site.
- **Green** (`6fff0d1`, `ops.py:116`): `except (ValueError, RecursionError)` with a comment
  explaining why RecursionError is not a ValueError.
- **My attacks re-run** (direct `_read_leg`): 30k-deep `[` (under the 64 KiB bound) → `failed`
  "not valid JSON" + 160-char snippet — no 500; my original 200k-deep payload → the size bound
  fires FIRST → `failed` "too large" — the vector is closed doubly (catch + bound).

### F-05-03 (unbounded read + unbounded detail echo) — **CLOSED**

- **Red re-run at `df79322`**: oversize test fails pre-fix (loaded + misreported), bounded-detail
  test fails pre-fix (5000-char detail echoed full).
- **Green source, all returns walked** (`ops.py:87-155`): read capped at `_MAX_STATUS_FILE_BYTES`
  (64 KiB, `fh.read(limit + 1)` — oversize never loaded in full, never parsed, warning-logged);
  `_bounded_detail` (160 chars + "... (truncated)") applied on the ok AND ok=false paths; the
  malformed path was already bounded at 160; the remaining paths (not-running/unreadable/empty/
  oversize/ts-None/stale) echo NO file content — "bounded on ALL paths" verified literally.
- **My attacks re-run**: 5 MB detail → `failed` "too large" (was: 200-ok with the full 5,000,000-
  char echo); 5000-char detail → ok, detail 175 chars; boundary exact: 160 chars unchanged, 161
  chars truncated; ok=false path bounded too (9k detail → 175); file exactly at the bound is not
  "too large".

### F-05-04 (two script fail-open edges) — **CLOSED**

- **Red re-run at `4f93bef`**: 3 of 4 new tests fail pre-fix — direct-path dir (WARN "absent"),
  source pin (string absent), fake ok-token (`PASS`, "5 PASS, 0 FAIL" — the exact masking class).
  The compose-run stub test passes both ways — the implementer's caveat #1, confirmed exactly as
  they stated.
- **Green source** (`876bf2e`): direct path gains the `-d` arm → `error`; compose-run fallback
  `elif [ -d /dumps/$name ]; then exit 43; else exit 42` — 42 stays genuinely-absent, every other
  rc (incl. 43) leaves state `error`; ok-detection anchored to the FIRST line's top-level field:
  `^[[:space:]]*\{[[:space:]]*"ok"[[:space:]]*:[[:space:]]*true`.
- **Battery (d) re-run against a REAL scratch compose project** (caveat 1 discharged — see below):
  in-container command verified directly: dir → **rc=43**, genuinely-absent → **rc=42**; full
  script: dir present → `drill-status FAIL cannot read … (docker/volume read failed…)` — FAIL, not
  WARN, with the copy leg independent WARN; dir removed → `WARN absent` (benign case preserved);
  tampered `{"ok": false, … "detail": "tampered marker {"ok": true} inside"}` → `drill-status
  FAIL last drill run NOT ok` — the masked PASS is closed. The endpoint reports `failed` for both
  tampered classes (review 17 divergence proof + suite pins) — script/endpoint now agree.
- **Caveat-1 judgment**: the real path works end-to-end, so the stub's two-way pass is a
  **test-design wart (Minor, non-blocking)**: the stub replaces `docker` wholesale, so the
  in-container command string is never executed by that test — the source-level pin covers the
  string (and fails pre-fix, re-verified), the direct-path test covers the behavior, and my live
  re-run closes what the stub structurally cannot. Optional improvement (not required): a comment
  on the stub test recording the limitation. One method note for the record: the script `cd`s to
  REPO_ROOT (`ops-status.sh:90`), so scratch-project testing REQUIRES the `COMPOSE_FILE`
  override (as review 17 did) — my first run without it silently used the dev compose and gave a
  false WARN; caught, redone correctly.
- Observation (NOT a finding): a tampered file whose first line literally begins `{"ok": true`
  while a later top-level field says false would report ok under the documented first-line
  convention (a JSON parser takes the last duplicate key) — pathological, unreachable from
  producers, and the endpoint remains the authoritative surface.

### F-05-05 (null-ts pin) — **CLOSED**

- The pin asserts concrete behaviour: 200 + drill `failed` + "ts" in the detail + copy leg `ok`
  (leg independence — the PM dual-file requirement). Not vacuous on inspection.
- **No red phase** — stated plainly by the implementer (behaviour was already correct; I verified
  it manually in review 17 and re-verified it in my attack re-run: `{"ok": true, "ts": null}` →
  `failed`). Honest test-gap fold, exactly as review-16's F-04-01 precedent prescribes.
- **Teeth proven by mutation**: in a scratch worktree at HEAD, neutering the `if ts is None:`
  guard → exactly `test_null_ts_is_failed_and_legs_stay_independent` FAILS (1 failed / 15 passed,
  exit 1). The pin would catch the regression it exists for. Mutant removed.

## Caveat judgments (the implementer's four flags)

1. **F-05-04 compose-run stub weakness — confirmed and graded.** The stub test passes both
   pre- and post-fix (stub rc-43 already maps to the default error state; the real in-container
   command never executes under the stub). The genuine red is the source pin (fails pre-fix —
   re-verified) and the live battery-(d) re-run above (both edges hold on a real compose project).
   Graded: Minor test-design wart, non-blocking; production behaviour proven correct live.
2. **Large-detail behaviour change — ACCEPTABLE HARDENING, not a finding.** Rationale: (a) both
   changed input classes (161 chars–64 KiB detail; >64 KiB file) are reachable only via
   tampered/corrupt volumes — the producers cap detail at 300 bytes (`json_safe` head -c, verified
   in review 17); (b) the direction is fail-closed and consistent with the anti-masking contract;
   (c) the wire contract is unchanged — state enum and `{drill, copy, generated_at}` keys
   identical, `schemas/ops.py` untouched, and the widget renders whatever string arrives as text
   (frontend 94/94 re-run green; review-17 XSS posture unaffected); (d) the new behaviour is
   suite-pinned (oversize + bounded-detail tests). Recorded nuance for the PM: a legitimate
   producer detail of 161–300 bytes is now truncated at the endpoint echo (with an explicit
   marker) — consistent with the malformed path's pre-existing 160-char convention; the script
   (operator terminal) does not bound and is unaffected.
3. **F-05-01 arm order — verified** in source (`0)` before `0*)`, with an explanatory comment) and
   live (full knob matrix above, incl. the over-fix guard: `0` stays legitimate, no warning).
4. **F-05-05 pin teeth — verified** by mutation (above): the pin fails when the behaviour it
   pins is broken, passes when it is correct.

## Regressions (my runs, exit codes echoed; pipestatus for piped runs per KI-018)

```
backend: pytest tests/test_ops_status_script.py -q                      → 28 passed, exit 0
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest tests/test_ops_backup_status.py tests/test_dashboard.py -q
                                                                          → 21 passed, exit 0 (16 + 5)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest tests/test_authz.py -q
                                                                          → 323 passed, exit 0
backend: pytest -q -m "not integration" --cov=app                        → 194 passed, exit 0 (185 + 9 new script tests)
backend: POSTGRES_PORT=15432 REDIS_PORT=16379 pytest -q -m integration --cov=app
                                                                          → 652 passed, exit 0 (2m23s) (648 + 4 new endpoint tests)
backend: ruff check --no-cache app scripts tests                         → All checks passed!, exit 0
backend: mypy                                                            → Success: no issues found in 85 source files, exit 0
backend: bandit -c pyproject.toml -r app -q                              → exit 0 (comment-parse warnings only)
frontend: npx vitest run                                                 → 94 passed (94), exit 0
frontend: npx tsc -b                                                     → exit 0
frontend: npm run lint (oxlint)                                          → exit 0
gitleaks git --log-opts="7028712..HEAD"                                  → no leaks found, exit 0
```

Count arithmetic all reconciles: unit 185+9=194 (F-05-01 ×5 + F-05-04 ×4), integration 648+4=652
(df79322), script 19+9=28, authz 323 unchanged, frontend 94 unchanged (backend-only remediation,
as expected).

## Live dev-stack checks (left as found)

```
./scripts/ops-status.sh                              → six lines + summary 2P/3W/1F, disk FAIL (7% free), exit 1
OPS_DISK_MIN_FREE_PCT=0|08|09|018|010|10|abc         → full matrix as per F-05-01 section above
SCRATCH compose project (postgres:16-alpine backups service, scratch volume, COMPOSE_FILE override):
  in-container read: dir → rc 43; absent → rc 42     → both verified directly
  script: dir present → drill FAIL "cannot read" (copy independent WARN)
  script: dir removed → drill WARN absent
  script: tampered ok=false + fake "ok": true token → drill FAIL "last drill run NOT ok"
  → project + both volumes removed after; dev /dumps re-verified EMPTY; dev + test stacks healthy
```

## FINAL VERDICT — P9-05 wave: **ACCEPT**

All five findings CLOSED with reproduced evidence: the Major (F-05-01) is fixed with the arm-order
care my finding prescribed, its red re-proven at `4e76413` (crash-after-2-of-6 class), and the
full knob matrix verified live; F-05-02/03 close the never-500 holes doubly (catch + bound) with
my original attack payloads re-run; F-05-04's two fail-open edges are hardened and re-proven
against a REAL scratch compose project (battery (d) re-run: dir → FAIL, absent → WARN, fake-token →
FAIL); F-05-05's pin is mutation-proven to have teeth, with its no-red-phase status honestly
stated. The implementer's two behavioural caveats are graded acceptable (stub wart = Minor
observation; large-detail truncation = sound fail-closed hardening with the wire contract intact).
Regressions fully green with counts reconciling; gates clean; no secrets; migrations untouched.
No new findings. The wave is acceptance-ready for PM review.