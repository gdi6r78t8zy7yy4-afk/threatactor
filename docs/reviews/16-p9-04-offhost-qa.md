# Phase 9 QA review 16 — P9-04 off-host backup + drill schedule (2026-12-17)

Independent review by the qa-security-engineer subagent (ADR-027 pipeline, sequential dispatch).
I did not produce any of the work under review. Every load-bearing claim was re-executed myself —
the three backup suites, both red states (in throwaway worktrees), the MinIO-unobtainable and
digest-pin claims, the compose gating, the busybox-ash arithmetic diagnosis, the full integrity
attack battery against a live SeaweedFS target, and every quality gate. Commands and raw results
(including exit codes, per KI-018) are in §Evidence. Review pinned to `c2ae3d3` (branch `main`,
clean tree; stacks left exactly as found).

Commits under review:

- **P9-04** red `51ff818` (test-only: KI-021 leading-zero pinning test, +31) → red `2df4da8`
  (test-only: off-host contract pins + restore-from-S3 proof, +454) → green `afda8d2`
  (`scripts/offhost-replicate.sh` new 164 lines, `scripts/scheduled-backup.sh` KI-021 fix +
  `.verified` marker + prune/reap, `docker-compose.yml` offhost service,
  `docker-compose.test.yml` seaweedfs service, `.env.example` RESTIC_PASSWORD + knobs,
  both test files extended) → orchestrator doc fold `c2ae3d3` (RUNBOOK off-host section + RPO
  note rewrite, KI-020 off-host leg CLOSED / alert-wiring leg remains, KI-021 CLOSED,
  TEST_RESULTS row, TASKS row).

Acceptance: docs/TASKS.md row P9-04 · context: ADR-028 decisions 2–3 · closes the KI-020
off-host residual, folds KI-021 · inherits KI-027 (bootstrap-against-shared-cluster caveat —
not exercised by this task's suites).

## Verdict

| Task | Verdict | Findings |
|---|---|---|
| P9-04 | **ACCEPT_WITH_MINORS** | F-04-01..F-04-05 (all Minor) |

**Stated plainly: no Critical or Major findings — nothing blocks DONE.** The headline property
("never claim a good copy that doesn't exist") survived every attack I threw at it, including
the one I expected to break it (corrupted dump WITH a valid `.verified` marker — refused at the
copy-time checksum gate, §Attack battery (b)). The MinIO→SeaweedFS substitution is **judged
sound and honestly documented** (§Substitution judgment). Both red states are honest — I
re-executed them myself in worktrees and got exactly the claimed failure counts. Five Minors:
four are test-pinning/doc gaps around behaviour I verified manually, one is an ADR-coherence
note. The PM items to weigh are listed in §PM must-weigh.

## Findings

| ID | Severity | File:line | Issue | Suggested fix |
|---|---|---|---|---|
| F-04-01 | Minor (test gap) | `backend/tests/test_backup_offhost.py` (absent test); mechanism at `scripts/offhost-replicate.sh:106-119` | The copy-time checksum re-verification — the second integrity gate and half of the task's own headline wording ("checksum re-verified at copy time", RUNBOOK line 301-303 "pinned by test") — has **no pinning test**. The suite covers the happy path and the no-verified-dump path; the strongest failure mode (`.verified` marker present, dump corrupted afterwards → must refuse to replicate and report ok=false) is defended by code only. I reproduced it manually (§Attack battery (b)): it works — but a future refactor of the marker loop (e.g. dropping the `sha256sum` re-check) would keep all 7 tests green. This is the project's own F-01 lesson (mutation-verified pins) applied one layer deeper. | Add a pinning test in the off-host suite: capture via sidecar (marker written) → truncate the dump keeping marker + sidecar → run replicator → assert exit 0, `last-copy-status.json` ok=false, and restic snapshot count unchanged. Cheap: reuses the existing `seaweedfs` + `_clean_dumps` fixtures. Fold before P9-08 rehearsal. |
| F-04-02 | Minor (docs) | `docs/RUNBOOK.md:228-237` vs `:317-319`, `:286-296` | The copy-pasteable **monitoring hook** covers only `last-drill-status.json`. `last-copy-status.json` freshness is covered by prose ("alert unless ok AND fresh (same hook pattern as the drill status)", "check both files") but an operator must hand-adapt the snippet — and this is precisely the detection path for a silently dead off-host leg (attack (d) semantics: a stale file reflects the last actual state; nothing else notices). KI-020's alert-wiring residual is recorded honestly, but the RUNBOOK should make the copy-file hook as turnkey as the drill one. | Add a second hook block (or parameterise the existing one by status file + staleness window) for `last-copy-status.json`; cross-reference from the RPO note. Non-blocking — P9-05's ops-status widget is the durable fix and its scope already includes off-host copy freshness. |
| F-04-03 | Minor (docs) | `docs/RUNBOOK.md:298-336` (off-host section) + `:338-345` (failure-modes table) | **restic stale-lock recovery is undocumented.** If the off-host container is killed mid-`restic backup` (OOM, host restart, `docker compose down` at the wrong moment), restic leaves a lock in the repo; from 0.17.0 onward every subsequent backup fails with exit 11 until `restic unlock` removes the stale lock (restic design: locks are stale after 30 min or when the holding process is gone on the same host; `unlock` only removes stale locks). The failure mode is SAFE — the script's `restic backup` failure path writes ok=false (verified by reading lines 151-153; §Attack (c) exercises the adjacent repo-unusable paths) and the last good copy stays in the repo — but an operator following the RUNBOOK today has no pointer to `restic unlock`. | Add one row to the failure-modes table ("repository is already locked" → stale lock from a killed run → confirm no live holder, then `restic unlock`) and a line in the off-host section. |
| F-04-04 | Minor (test weakness) | `backend/tests/test_backup_offhost.py:328-352` | `test_offhost_keep_count_leading_zero_rejected` asserts only that "WARNING" appears in the output. It does not assert that replication still proceeded, that the dump was kept, or that no snapshot was forgotten — the sidecar's twin (`test_leading_zero_keep_count_rejected_not_octal_misparsed`) additionally pins "fresh dump kept". Warning-only pinning is the weaker half of the same contract; a mutant that warns and then *does* something unsafe with the invalid value would pass. | Strengthen: after the KEEP=08 run, assert the replicator exited 0, the status is ok=true with a snapshot actually created (or, if the intent is forget-disabled, that the existing snapshot count is unchanged), mirroring the sidecar test's "dump kept" assertion. |
| F-04-05 | Minor (docs coherence) | `docs/DECISIONS.md` ADR-028 decision 3 | ADR-028 d3 still names **MinIO** as the restore-proof test vehicle. The substitution is documented in the RUNBOOK (`:329-336`), TEST_RESULTS, both red/green commit messages, the compose comments and KI-020 — but the ADR itself carries no amendment note. Project precedent exists for exactly this (ADR-027 carries an inline "Amended 2026-12-16" paragraph). An ADR is the document a future operator/auditor reads first; a stale named vehicle invites the same investigation all over again. | One-paragraph amendment to ADR-028 d3: MinIO became unobtainable anonymously (evidence pointer: RUNBOOK/RUNBOOK deviation note + the 2026-12-16 registry checks), SeaweedFS 4.58 digest-pinned substituted, contract preserved. |

### Graded trade-offs and deviations (no finding — recorded for PM)

- **MinIO→SeaweedFS substitution — RATIFIED (judged sound; see §Substitution judgment).** The
  brief named MinIO; MinIO is empirically unobtainable anonymously (my own `docker manifest
  inspect` on both registries: exit 1; timeline externally corroborated — Docker Hub repo
  deleted 2026-09-11, quay.io anonymous 401 from 2026-09-24, GitHub repo archived 2026-04-25,
  source-only since Oct 2025, seven 2026 security advisories with no community release). The
  acceptance contract — "restore-from-S3 proven against a REAL S3-API target, profile-gated,
  digest-pinned, no production credentials; production S3 = config swap" — holds on every axis
  I could test, and the deviation is documented in RUNBOOK + TEST_RESULTS + commit messages +
  KI-020 as the brief required.
- **Sibling `last-copy-status.json` vs the acceptance wording "copy freshness recorded in the
  drill status file".** Deliberate deviation, documented in the green commit ("sibling of
  last-drill-status.json"), the TASKS history ("keeps P8-08 semantics intact") and the RUNBOOK.
  Graded acceptable: overloading the drill status file would have mixed P8-08's semantics and
  made both legs' freshness ambiguous; the sibling file on the same volume preserves the exact
  {ok, ts, detail} contract and the same monitoring pattern. PM should ratify the wording
  deviation explicitly (same class as P9-03's F-03-02 ratification).
- **KI-020 closure is a partial closure, stated as such.** The off-host leg is closed with
  evidence; the alert-wiring leg explicitly remains operator duty per ADR-028 d4 (conscious
  launch residual with a recorded revisit trigger). The RUNBOOK/KI text is consistent — no
  over-claim found.
- **KI-026 remote skip — verified by reading, not re-executed.** The module-level skip guard
  (`test_backup_offhost.py:115-124`) is byte-identical in pattern to the sidecar suite's, which
  is proven to skip in GitHub Actions (service containers, no compose project). Reproducing the
  remote skip live would require stopping a running stack (destructive to the dev session);
  recorded as read-verified, same pattern as the proven suite.
- **`RESTIC_REPOSITORY: ${RESTIC_REPOSITORY:-}`** (empty compose default) + the script's `:?`
  runtime guard is the documented double-guard the orchestrator verified on the fresh-clone
  path; I confirmed the runtime guard fires by name (script line 43) — no finding.

### Checked and found sound (no finding)

- **P8-08 safety paths untouched by the `.verified`/prune additions.** The `afda8d2` diff to
  `scheduled-backup.sh` is exactly: (1) the KI-021 case-pattern rewrite, (2) the `.verified`
  marker write after a successful drill, (3) prune now deletes `${old}.verified` alongside the
  dump, (4) the orphan-reap loop extended to `*.verified` with the same "only ever delete a
  sidecar, never a dump" structure. The identity guard (`PGDATABASE:?`, `VERIFY_SCRATCH_DB`
  marker discipline — in `verify-backup.sh`, untouched by this task), the never-prune-below-1
  rule (`PRUNE=1` only for `^[1-9][0-9]*$` → `$((KEEP+1)) ≥ 2` → at least one dump kept), the
  failed-capture prune skip and the F-06/F-07/F-08 paths are all byte-unchanged (diff read
  line-by-line). The 12 original sidecar tests are unmodified except the cleanup glob
  (`*.verified` added) and are green in my run.
- **KI-021 fix semantics under busybox ash.** I ran the exact case pattern in the off-host
  container's busybox ash (same shell class as the sidecar's postgres:16-alpine): `""`, `08`,
  `014`, `0078`, `-1`, `abc`, `+1`, `0`, `00` all classify invalid (forget/prune disabled +
  warning); `1`, `7`, `14`, `10` classify valid. The pre-fix hazard is reproduced verbatim:
  `$((014 + 1))` = 13 (over-prune as octal), `$((08 + 1))` and `$((0078 + 1))` are fatal
  "arithmetic syntax error" (exit 2 in a probe subshell; in the pre-fix script this aborted the
  prune subshell silently — exactly what the KI-021 red run showed at line 146). The same
  discipline is applied verbatim to `BACKUP_OFFHOST_KEEP` (read; pattern identical).
- **Compose hygiene.** Plain `docker compose config --services` lists exactly
  `postgres redis worker api` — offhost/seaweedfs are profile-gated out of the default stack
  (P9-02's zero-base-changes discipline: the base compose diff is a single additive +35-line
  hunk, nothing else touched). The base stack's behaviour is unchanged. SeaweedFS is
  tmpfs-backed (`type: tmpfs, target: /data`), `restart: "no"`, healthcheck-gated, and torn
  down by the suite fixture (verified: no leftover containers after my runs). The `entrypoint:
  []` hack is verified live: `sh` runs as PID-1 process, `restic 0.17.3` on PATH at
  `/usr/bin/restic`.
- **Secrets hygiene.** `RESTIC_PASSWORD` is never echoed by the script (read: only
  fail-by-name guards and restic invocations that consume it from the environment); compose
  interpolates it with `:?` and the script re-guards for direct runs (double guard confirmed
  by reading both layers). `.env.example` carries only the placeholder
  `change-me-openssl-rand-hex-32`, documented in the RUNBOOK as NOT a secret. Test fixtures use
  synthetic values (`p904-test-*`) with explicit comments. Host `.env` remains 0600. gitleaks
  clean over the task range AND full history (§Evidence #11). Rotation path documented
  (`restic key migrate`, never silent re-init; key loss = repo loss stated in script header,
  `.env.example` and RUNBOOK).
- **Decoupled-loops design.** Sidecar (capture+drill) and offhost (replicate) are separate
  resident services sharing `backup-dumps`; the off-host leg re-verifies the checksum before
  copying (attack (b) proves the gate). The verified-but-not-yet-replicated window is honest:
  `last-copy-status.json` only ever reflects an iteration that actually ran, and its `detail`
  names the exact dump replicated — the RUNBOOK RPO note states the window semantics explicitly
  ("the OFF-HOST copy is the newest *replicated verified* dump", worst ~48h at daily defaults).
  Race analysis (no destructive interleaving found): two offhost instances → the marker
  check-then-act can duplicate one snapshot (restic backup is append-only; `forget --keep-last`
  is convergent; both status writes are honest `true`); sidecar prune deleting a dump mid-`restic
  backup` → restic fails → ok=false (safe direction); restic's repo lock prevents concurrent
  repository writers from corrupting state. Compose runs exactly one offhost instance
  (`restart: unless-stopped`, no scale); running two is operator misuse with bounded,
  non-destructive consequences.
- **Stale-status semantics (attack (d)).** The file is written only by the replicator's own
  iterations; when the replicator dies the file freezes at the last actual state — it can never
  claim a copy that never existed, but neither does it decay. Detection is therefore the
  operator's freshness hook (F-04-02 covers the RUNBOOK gap). This matches the P8-08 drill-file
  semantics exactly — consistent, documented, and the honest design given the no-alert-channel
  launch posture.
- **Forged-marker boundary (attack (e)), stated honestly.** An attacker with WRITE access to
  the `backup-dumps` volume can co-forge a dump + `.sha256` + `.verified` marker; the replicator
  would then replicate the forged content and report ok=true. That is a game-over boundary, not
  a defect: the same attacker can delete dumps, status files and markers outright, or tamper
  with the scripts on the host. The checksum re-verification defends the realistic threat —
  post-verification corruption or dump-only tampering (attack (b) proves the gate fires) — not
  coordinated forgery by an entity that already owns the volume. No additional control is
  warranted at this threat level; volume/host access control is the boundary.

## Restore-from-S3 proof teeth (brief item 3)

`test_restore_from_s3_produces_a_restorable_platform_database` **has teeth; it cannot pass
vacuously**:

- It drives the REAL chain end-to-end: real `pg_dump` via the sidecar in the real backups
  container (P8-08 chain, including its own verify-backup drill + `.verified` marker) → real
  `offhost-replicate.sh` → real `restic backup` against a REAL SeaweedFS S3 endpoint (not
  mocked — the fixture starts the actual container and waits for its healthcheck) → real
  `restic restore latest` pulling back FROM S3 → real `pg_restore` into a fresh scratch DB.
- The content assertions run against **RESTORE_DB** (the S3-restored database, created fresh
  with `_drop`/`CREATE DATABASE` and dropped in `finally`) — NOT against the source DB. The
  nasty seed rows (comma+quotes, embedded newline, unicode 熊猫ＡＢＣ) are checked verbatim
  against the restored DB, plus platform proof (`alembic_version` + `threat_actor` present) and
  users-table content. Since only SRC_DB's dump contains those exact rows, asserting them in
  RESTORE_DB ties the content to the S3 round-trip specifically.
- The copy-status assertion (ok=true + ts + detail) sits between replication and restore, so
  the test also pins the status-file contract on the success path.
- I additionally reproduced the chain myself against a live SeaweedFS (§Evidence #9) and re-ran
  the suite itself (7 passed, exit 0) — the proof is reproducible, not a one-off.

## Red honesty (brief items 1/4)

Both red states re-executed by me in throwaway worktrees at the red commits (test files only;
`.env` symlinked for compose interpolation; worktrees removed afterwards):

- **KI-021 (`51ff818`)**: the three parametrised cases FAIL against the pre-fix script — exit 1,
  `3 failed, 12 deselected`. The failure output shows the exact claimed mechanism: capture +
  drill succeed, sidecar exits 0, pruning silently skipped with NO warning, and for `0078` the
  pre-fix script emits `/ops/scheduled-backup.sh: line 146: arithmetic syntax error`. The
  commit is test-only (+31 lines, one file).
- **Off-host (`2df4da8`)**: exactly **4 failed + 3 errors**, exit 1 — the four contract pins
  fail (script absent, offhost/seaweedfs services absent, RESTIC_PASSWORD absent from
  `.env.example`) and the three container tests error on the missing seaweedfs service. Matches
  the commit message's claimed accounting verbatim. Test-only (+454 lines, one file).

TDD order is honest: test-only reds precede the green, the green touches no test semantics
(the `afda8d2` test-file diff is formatting + one added returncode assertion + the cleanup-glob
extension — read in full; nothing weakened).

## Substitution judgment (brief item 1)

**The contract holds; the substitution is sound and honestly documented.**

1. **Unobtainability (my own runs):** `docker manifest inspect minio/minio` → exit 1;
   `docker manifest inspect quay.io/minio/minio:latest` → exit 1. Externally corroborated
   (multiple independent 2026 write-ups + the repo's own README "THIS REPOSITORY IS NO LONGER
   MAINTAINED"): Docker Hub deleted the repo 2026-09-11, quay.io serves 401 to anonymous pulls
   since 2026-09-24, GitHub archived 2026-04-25, source-only since Oct 2025, seven 2026
   security advisories without a community release. The brief's named vehicle is genuinely
   unobtainable as an anonymously-pullable test dependency.
2. **The pins resolve and are the claimed tags (my own runs):**
   `docker buildx imagetools inspect chrislusf/seaweedfs:4.58` → digest
   `sha256:f26673b1…ea168` — exact match to the compose pin; `restic/restic:0.17.3` →
   `sha256:8f5a62b4…76255a` — exact match. Both pinned digests also resolve directly
   (`manifest inspect <tag>@<digest>` → exit 0).
3. **Real S3-API target, exercised end-to-end, not mocked:** the suite starts the actual
   SeaweedFS container (tmpfs-backed, healthcheck-gated), restic initialises a real repo on its
   S3 gateway, backs up, restores from it, and I independently ran init/backup/restore/snapshot
   listings against the same service during the attack battery (§Evidence #9). SeaweedFS's own
   README lists restic among the clients that "work unchanged" against its S3 gateway — the
   commit's supporting claim is accurate.
4. **No production credentials; profile-gated; cannot leak into the default stack:** synthetic
   test-only values only; `profiles: ["offhost"]` on both services; `docker compose config
   --services` excludes both from the default stack; the suite tears the service down after the
   module (verified no leftovers).
5. **Production S3 = config swap:** `RESTIC_REPOSITORY` + `OFFHOST_S3_*` are plain env knobs
   (`.env.example` + RUNBOOK document B2/Wasabi/AWS/self-hosted-MinIO as endpoint+credentials
   swaps; `OFFHOST_S3_FORCE_PATH_STYLE=true` documented for MinIO/SeaweedFS-class endpoints).
6. **Honest documentation:** RUNBOOK §"Test target = SeaweedFS (P9-04 deviation,
   evidence-backed)" carries the deviation + the verification evidence; TEST_RESULTS records
   the orchestrator's manifest-inspect verification; both red/green commit messages and the
   test-module docstring state the substitution up front. The only gap is the un-amended ADR
   (F-04-05).

## Attack battery — "never claim a good copy that doesn't exist" (brief item 2)

All attacks executed live against the test stack with a real SeaweedFS target and the real
scripts (§Evidence #9 for commands; status files quoted verbatim):

| # | Attack | Expected | Outcome |
|---|---|---|---|
| (a) | Unverified dump present (junk file, no `.verified`, no sidecar) | never replicate; ok=false | **PASS** — replicator exit 0; status `{"ok": false, …, "detail": "no verified dump to replicate - …"}`; restic snapshot count **0** (repo initialised but empty — an empty repo claims nothing) |
| (b) | `.verified` marker present, dump CORRUPTED afterwards (truncated to 100 bytes; marker + sidecar intact) | copy-time checksum re-verification refuses; ok=false; nothing replicated | **PASS** — replicator exit 0; the corrupted dump was skipped at the re-check; with no other verified dump: status ok=false; snapshot count **0**. (Test gap for this case: F-04-01.) |
| (c) | Repository unusable at copy time — wrong restic password against the existing repo; unreachable S3 endpoint | never claim ok | **PASS** — both runs exit 0; status ok=false, detail "could not initialise the restic repository at … - no off-host copy exists". A mid-`restic backup` failure reaches ok=false structurally: the ONLY path writing ok=true after replication is a successful `restic backup` return (script lines 137-153); the else-branch writes ok=false. |
| (d) | Replicator dead → stale status file | file reflects last actual state; operator freshness hook detects | **PASS by design + doc gap** — the file is only ever written by an actual iteration; it cannot invent a copy. Detection = freshness hook; RUNBOOK instructs "check both files" but the copy-pasteable hook covers only the drill file (F-04-02). KI-020's alert-wiring residual covers the rest, recorded honestly. |
| (e) | Forged `.verified` marker by an attacker with volume access | graceful boundary, stated honestly | **Boundary documented** — co-forged dump+sidecar+marker WOULD be replicated and reported ok=true; but volume-write access is game-over for the local chain anyway (dumps/status/markers deletable, scripts tamperable). The re-verification gate defends the realistic dump-only corruption/tampering case (proven in (b)). No finding. |
| (f) | Concurrency: two offhost instances / offhost+sidecar race | no destructive interleaving | **Graceful boundary** — worst case a duplicated snapshot (append-only; restic lock serialises writers), check-then-act marker (benign), prune-mid-backup → restic failure → ok=false (safe direction). No destructive path found. |

Positive-path + idempotency (same battery): a fresh verified dump → replicated → ok=true with
the exact dump named in `detail`; immediate re-run → "copy is up to date" ok=true; snapshot
count stays **1** (no duplicate snapshots on re-run).

## Evidence (commands I executed, on this machine, 2026-12-17)

Tree state: pinned at `c2ae3d3`, `git status --porcelain` empty before and after (the only
change I make is this review doc). Dev stack + test stack (threatactors-test, 15432/16379) up
throughout; left exactly as found (final check: 6 threatactors containers up, 0 seaweedfs/
offhost/backups leftovers, dumps volume empty, no scratch/QA databases, worktrees removed).

1. **Backup suites, my own run** (the load-bearing re-run):
   `cd backend && POSTGRES_PORT=15432 REDIS_PORT=16379 .venv/bin/python -m pytest -q
   tests/test_backup_sidecar.py tests/test_backup_drill.py tests/test_backup_offhost.py`
   → **27 passed in 53.32s, exit 0** (sidecar 15 + drill 5 + off-host 7; matches the
   orchestrator's claimed 27/55.2s). Post-run leftovers: 0 matching containers, 0 scratch/p904/
   verify/precious databases on the test cluster, dumps volume empty.
2. **MinIO unobtainable (my own runs):** `docker manifest inspect minio/minio` → **exit 1**;
   `docker manifest inspect quay.io/minio/minio:latest` → **exit 1**.
3. **Digest pins resolve to the claimed tags (my own runs):**
   `docker buildx imagetools inspect chrislusf/seaweedfs:4.58` → `Digest:
   sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168` (compose pin —
   exact match); `… restic/restic:0.17.3` → `sha256:8f5a62b422a2cb1277ea0dd6e826fe1acf649e5b9f02d60e5268d5fd1976255a`
   (exact match). Both pinned digests resolve directly via `manifest inspect <tag>@<digest>`
   (exit 0 each).
4. **Compose gating:** `docker compose config --services` → `postgres redis worker api`
   (exit 0; offhost absent). With `-f docker-compose.yml -f docker-compose.test.yml
   --profile offhost` → includes `offhost` + `seaweedfs` (exit 0). Base-compose diff for the
   task is a single additive +35-line hunk (read in full).
5. **entrypoint [] hack (live probe):** `docker compose run --rm --no-deps offhost sh -c
   'echo shell-ok; command -v restic; restic version'` → `shell-ok`, `/usr/bin/restic`,
   `restic 0.17.3 compiled with go1.23.3 on linux/arm64` (exit 0).
6. **busybox-ash probe (in the off-host container):** the exact case pattern classifies
   `""/08/014/0078/-1/abc/+1/0/00` → invalid, `1/7/14/10` → valid; octal diagnosis:
   `$((014 + 1))` = 13; `$((08 + 1))` → "arithmetic syntax error" (probe subshell exit 2);
   `$((0078 + 1))` → same (exit 2). Probe script exit 0.
7. **KI-021 red, my own run** (worktree at `51ff818`, `.env` symlinked for compose
   interpolation): `pytest -q tests/test_backup_sidecar.py -k leading_zero` → **3 failed, 12
   deselected, exit 1**; failure output shows the pre-fix octal syntax error at line 146 with no
   WARNING (verbatim excerpt in §Red honesty). Worktree removed afterwards.
8. **Off-host red, my own run** (worktree at `2df4da8`): `pytest -q tests/test_backup_offhost.py`
   → **4 failed, 3 errors, exit 1** — exactly the claimed accounting. Worktree removed
   afterwards.
9. **Attack battery (live, test stack):** started `seaweedfs` (profile offhost) → healthy;
   created+migrated `threatactors_p904qa`; cleaned the dumps volume. Then, via
   `docker compose run --rm --no-deps` with explicit `-e` passthrough (the P8-08 harness
   pattern): (a) junk unverified dump + replicator → exit 0, status ok=false, snapshots 0;
   (b) sidecar capture (verify-backup: OK + "marked … off-host replication eligible", exit 0) →
   dump truncated to 100 bytes (marker+sidecar kept) → replicator exit 0, status ok=false,
   snapshots 0; positive: fresh sidecar capture → replicator exit 0, status ok=true naming the
   dump, snapshots 1 → idempotent re-run "copy is up to date", snapshots still 1; (c) wrong
   restic password → exit 0, status ok=false; (c2) unreachable endpoint `s3:http://127.0.0.1:1/…`
   → exit 0, status ok=false. Snapshot counts via `restic snapshots --json` + short_id count.
   All status JSON quoted verbatim in §Attack battery.
10. **Cleanup verification (after battery):** `docker compose rm -sf seaweedfs` exit 0; dumps
    volume 0 entries; `DROP DATABASE IF EXISTS` for p904qa/scratch/verify → remaining
    non-standard DBs: `[]`; worktrees removed (`git worktree list` → main only); 0 leftover
    containers.
11. **gitleaks (my own runs):** range scan `gitleaks detect --source . --redact --log-opts
    "244ed23..c2ae3d3"` → 4 commits scanned, no leaks, **exit 0**; full-history gate
    `gitleaks detect --source . --redact` → 276 commits scanned, no leaks, **exit 0**.
12. **Quality gates (my own runs):** `ruff check --no-cache tests/test_backup_sidecar.py
    tests/test_backup_offhost.py tests/test_backup_drill.py` → All checks passed, **exit 0**;
    `bandit -c pyproject.toml -r app -q` → **exit 0** (pre-existing informational nosec notes
    only); `mypy` → Success: no issues found in 83 source files, **exit 0** (the task's "mypy
    N/A" claim is also structurally true: `git show --stat afda8d2` touches **0** files under
    `app/` — I ran the gate anyway).
13. **Unit tier regression (my own run):** `pytest -q -m "not integration" --cov=app` →
    **166 passed, 631 deselected, exit 0** (matches the claimed 166).
14. **CI story (my own runs/reads):** `git log 244ed23..c2ae3d3 -- .github/workflows/ci.yml` →
    empty (ci.yml untouched by this task). ci.yml never invokes `docker compose` against the
    project files — the only two mentions are comments (redis-command sync note) — so the
    offhost service's `RESTIC_PASSWORD:?` can never break CI interpolation. The KI-026 skip
    guard exists in the suite (read; §Graded trade-offs for the not-re-executed caveat).
15. **Secrets hygiene checks:** `.env.example` contains exactly one `RESTIC_PASSWORD=` line
    (the documented placeholder); RESTIC_PASSWORD references exist only in the test file, the
    off-host script and docker-compose.yml (grep); host `.env` is `-rw-------` (0600) and
    contains a RESTIC_PASSWORD entry (count-only check, value never printed); test fixtures use
    synthetic `p904-*` values with explicit "never a real credential" comments.
16. **External corroboration (web, 2026-12-17):** MinIO timeline (Docker Hub deletion
    2026-09-11, quay.io 401 from 2026-09-24, GitHub archived 2026-04-25, source-only Oct 2025,
    2026 advisories) across multiple independent write-ups + the minio/minio README's own
    "NO LONGER MAINTAINED" banner; SeaweedFS README ("the AWS SDKs and CLI, rclone, restic,
    Spark, and Trino work unchanged") and active maintenance.

## Regressions (my runs, echoed exit codes)

| Gate | Result | Exit |
|---|---|---|
| Backup suites (sidecar 15 + drill 5 + off-host 7) | 27 passed (53.32s) | 0 |
| KI-021 red @ 51ff818 (worktree) | 3 failed (octal error, no warning — honest red) | 1 |
| Off-host red @ 2df4da8 (worktree) | 4 failed + 3 errors (honest red) | 1 |
| Full unit tier | 166 passed, 631 deselected | 0 |
| ruff (touched test files, --no-cache) | clean | 0 |
| bandit (app) | clean | 0 |
| mypy (ran despite N/A claim) | clean, 83 files | 0 |
| gitleaks range (4 task commits) | no leaks | 0 |
| gitleaks full history (276 commits) | no leaks | 0 |
| compose config (default stack) | api/postgres/redis/worker only | 0 |
| Attack battery (a/b/c/c2 + positive + idempotency) | all honest outcomes | 0 |
| Leftovers after battery | none (containers/DBs/volume/worktrees) | — |

## PM must-weigh

1. **The substitution itself** — ratified by me on the evidence above; the formal act is yours
   (accept the deviation + land the one-paragraph ADR-028 amendment, F-04-05).
2. **The sibling status-file wording** — "copy freshness recorded in the drill status file"
   (acceptance) delivered as a sibling `last-copy-status.json`; documented and graded sound,
   but ratify the wording deviation explicitly.
3. **KI-020's residual split** — off-host leg CLOSED; alert-wiring leg remains operator duty per
   ADR-028 d4. The RUNBOOK is honest about it; make sure the go/no-go checklist (P9-08) keeps
   the wiring on the operator's list rather than treating KI-020 as fully gone.
4. **Verified-but-not-yet-replicated window** — semantics are documented (off-host RPO ≤ dump +
   replication interval, worst ~48h at daily defaults). P9-05's ops-status widget (P9-05b is
   already in scope for copy freshness) is the right place to surface BOTH status files +
   freshness; F-04-02's hook block is the interim manual-check path.
5. **F-04-01 (the unpinned corrupted-dump gate)** — behaviour verified by me manually, but it is
   the task's headline property; land the pinning test before P9-08's rehearsal so the rehearsal
   itself cannot regress it silently.

## FINAL VERDICT — P9-04: **ACCEPT_WITH_MINORS**

Rationale: every load-bearing claim re-executed by me and green — 27 backup-suite tests
(exit 0), both red states reproduced with exactly the claimed failure counts (exit 1), digest
pins resolve to the claimed tags, the default stack is untouched, the integrity property
survived the full attack battery including the corrupted-dump-with-marker case, the
restore-from-S3 proof has real teeth (content asserted against the S3-restored DB, not the
source), secrets hygiene is clean (gitleaks 0 over range and full history), and all quality
gates are exit 0. The MinIO→SeaweedFS substitution is empirically justified, contract-preserving
and honestly documented. Five Minor findings — four are pinning/doc hardening around behaviour
I verified manually, one is ADR coherence — none blocks DONE. The PM items in the section above
are judgment calls, not defects.