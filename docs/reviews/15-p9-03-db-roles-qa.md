# Phase 9 QA review 15 — P9-03 least-privilege DB roles + secrets hardening (2026-12-16)

Independent review by the qa-security-engineer subagent (ADR-027 pipeline). I did not produce any
of the work under review. Every load-bearing claim — including the implementer's own flagged
DEFINER change and the bootstrap idempotency story — was re-executed myself against real
PostgreSQL; commands and raw results are in §Evidence. Review pinned to `4102f43` (branch `main`,
clean tree).

Commits under review:

- **P9-03** red `1da0bd6` (test-only: `test_db_roles_sql.py` + `test_db_roles.py`, 415 insertions)
  → green `f472a46` (`app/core/db_roles.py`, migration `0025_least_privilege_db_roles.py`,
  `scripts/bootstrap_db_roles.py`, compose base+test overlay, Makefile `migrate`, `.env.example`,
  `ci.yml`) → `7622756` (post-hoc password-resolution tests — **honestly labelled** as passing on
  arrival; db_roles.py coverage 76%→98%) → `4ef4886` (comment accuracy, verified no behavior
  change) → orchestrator doc fold `4102f43` (RUNBOOK "Database roles & secrets", KI-003 note,
  TEST_RESULTS row, TASKS row).

Acceptance: docs/TASKS.md row P9-03 · architecture contract: ADR-028 decision 6 · closes the
KI-003 wontfix note.

## Verdict

| Task | Verdict | Findings |
|---|---|---|
| P9-03 | **REJECT** | F-03-01 (Major, latent), F-03-02 (Minor, scope — PM decision) |

**Stated plainly: the Major finding blocks DONE.** F-03-01 is a one-line fix plus a pinning test;
with it, everything I re-executed in this review is at or above the bar, and re-review should be
trivial. The headline security-model change (INVOKER→SECURITY DEFINER) — the item the implementer
flagged as top QA scrutiny — is **confirmed sound on every axis I could test** (§Evidence #5–6,
§DEFINER reproduction below). The red state is honest. Idempotency is real but incomplete: the
dev-stack incident class (linked-sequence ownership) is only half fixed.

## Findings

| ID | Severity | File:line | Issue | Suggested fix |
|---|---|---|---|---|
| F-03-01 | **Major** (latent) | `backend/app/core/db_roles.py:214-218` (`_linked_sequence_exclusion`), consumed by `ownership_transfer_sql`/`ownership_restore_sql` → migration 0025 step 5 and `scripts/bootstrap_db_roles.py` step 5 | The linked-sequence exclusion filters `pg_depend.deptype = 'i'` only. Sequences of **serial columns** are recorded with deptype **`'a'`** (auto) and slip through the filter; PostgreSQL then refuses `ALTER SEQUENCE … OWNER TO` on *any* linked sequence → bootstrap/0025 crashes mid-run: `FeatureNotSupportedError: cannot change owner of sequence "qa_probe_id_seq" — Sequence is linked to table "qa_probe"`, exit 1, **partial state** (roles + grants + default privileges committed; ownership transfer not applied). Deterministic — re-runs fail identically until the offending relation is removed or the code is fixed; `make migrate` stalls at stage 1. **Reproduced** on a fresh postgres:16 container (§Evidence #7): serial table in `public` → bootstrap exit 1; `pg_depend` shows serial = `'a'`, identity/OWNED-BY = `'i'` (the dev-stack incident's `audit_log_id_seq` is identity — verified — which is why the committed fix healed dev). Current platform schema is **unaffected** (the only platform sequence is identity-derived; no `serial` column exists anywhere in the migration history — grep-verified), hence latent, not Critical. Reachable via: cti_worker's schema CREATE, any future migration adding a serial column, or manual DDL on a living dev DB. The same helper feeds the **downgrade** (`ownership_restore_sql`) — the 0025 round-trip breaks identically on a serial schema. This is the *same failure class* as the implementer's own reported incident (partial state from a linked-sequence ownership error); the committed fix covers only the `'i'` half. Test blind spot: `test_db_roles_sql.py:113` pins `"'i'" in sql` (the incomplete filter's presence) and its comment enumerates only "OWNED BY / identity"; no integration test creates a serial-column table (`p903_probe` uses `id integer PRIMARY KEY`). | One line: `d.deptype IN ('i', 'a')` in `_linked_sequence_exclusion()` (shared by transfer + restore — linked sequences follow their table, verified empirically: after `ALTER TABLE qa_probe OWNER TO cti_migrate` the serial sequence's owner followed automatically, so excluding both deptypes is correct). Update the test comment; the existing `"'i'" in sql` assertion still passes after the fix (substring preserved). Add a pinning test — cheapest is a unit assertion on the `IN ('i', 'a')` form; stronger is an integration step that creates a serial table and re-runs the transfer. |
| F-03-02 | Minor (scope — PM decision) | `backend/app/core/db_roles.py:191` (`schema_grant_statements`), compose worker comment | cti_worker's `GRANT CREATE ON SCHEMA public` is **not needed by the partition cron** — empirically redundant: the worker's `ensure_future_partitions(13)` call succeeded and created the 2028-01 partitions through the DEFINER function, which runs as cti_migrate (which holds schema CREATE itself). The grant is headroom ("operational DDL surface"), not necessity. It **is within the accepted row wording** ("cti_worker (no DROP)") and ADR-028 d6's deliberate api/worker distinction, and the blast radius is bounded: the worker can create junk tables in `public` but api cannot read them (default privileges are per-creator), and it still cannot DROP/TRUNCATE/ALTER anything. The implementer offers a one-line revoke. | PM decision, non-blocking: keep (ADR-compliant, survives future security-model changes to the function) or tighten (remove the worker line from `schema_grant_statements` + the matching unit assertion + the compose comment). If kept, the RUNBOOK's role matrix should keep describing it as headroom, which it currently does. |

### Graded trade-offs and deviations (no finding — recorded for PM)

- **`7622756` post-hoc password-resolution tests — honestly labelled, teeth confirmed.** The
  commit says up front they pass on arrival (not red-first). I attacked what they pin: env-first /
  `.env`-fallback ordering, missing-only resolution (existing roles never re-set), fail-fast-by-name
  `RuntimeError`, and SQL-hostile rejection — all four tests assert real behaviour via
  `monkeypatch`ed `_REPO_ROOT`, not mock choreography. Coverage claim re-executed: `app/core/db_roles.py`
  at **98%** from the unit tier alone (98 stmts, 1 miss — line 101, the defensive "no `.env` file"
  branch). Same deviation class as P9-06's `999e1ff`, consistently handled.
- **`4ef4886` comment accuracy — verified no behavior change.** Diff scan: every changed line is
  docstring/comment prose (invoker-era wording → definer-era wording). Ruff re-run clean.
- **KI-003 closure honesty.** The worker still receives `DATABASE_URL` (the P7-05 wontfix rationale
  stands — `get_settings()` validates required vars for every process), but now under a
  least-privilege role. The compose worker comment and RUNBOOK state this explicitly rather than
  claiming the var was removed. Honest accounting.
- **DEFINER security-model change — graded sound (the crux; see §DEFINER reproduction).** Necessity
  confirmed in both directions; search_path pinning verified live; body verified fixed SQL; EXECUTE
  ACL verified to be exactly worker+migrate; api still gets a plain 42501 at the function gate.
- **Post-stamp 0025 divergence — resolved empirically.** The dev volume was stamped by an earlier
  0025 revision; the bootstrap stage compensates on every `make migrate`. I verified the dev
  catalog now *equals* the final 0025 output (§Evidence #18) and that a **fresh** database gets
  everything from 0025 alone via the CI-style path — alembic as owner, no bootstrap script — on a
  throwaway container (§Evidence #8). No drift remains.
- **gitleaks commit count.** TASKS row says "261 commits clean"; my full-history scan reports 263
  commits, **no leaks found**, exit 0 (two doc commits landed after the claim). Benign count
  drift, not a finding.
- **bandit unused-nosec warnings.** The B608 `# nosec` comments in `db_roles.py` are currently
  *unused* (bandit doesn't flag those lines — the SQL is constants + catalog-driven). Informational
  only; exit 0. Defensive nosec comments are harmless; no action.

### Checked and found sound (no finding)

**The crux — `ensure_future_partitions` INVOKER→SECURITY DEFINER (migration 0025 §3b +
`partition_function_statements`):**

- **(a) Necessity argument — CONFIRMED, both directions.** As cti_worker, direct
  `CREATE TABLE … PARTITION OF audit_log …` → **42501** (the worker is not the parent's owner —
  PostgreSQL enforces this). As cti_worker, `SELECT ensure_future_partitions(13)` → **ok**, and it
  *really created* `audit_log_2028_01` + `collection_run_2028_01` (13 months past 2026-12 is beyond
  the fixed 2026-01..2027-12 window, so genuine CREATEs — not no-ops), owned by **cti_migrate**
  (proof the definer ran as the table's owner). Without the repair, the worker's daily cron would
  fail the moment a partition is actually missing — exactly as documented.
- **(b) search_path truly pinned.** Live `pg_proc.proconfig` = `{search_path=public, pg_temp}` on
  both throwaway and dev stacks. The body references only `pg_catalog` builtins (`now`,
  `date_trunc`, `make_interval`, `to_char`, `format`, `pg_class` — pg_catalog is implicitly searched
  first and cannot be shadowed from `public`) plus the two platform tables by name. No hijack
  vector: even with the worker's schema CREATE, nothing the worker can create in `public` resolves
  ahead of pg_catalog for any name the body uses.
- **(c) Body is fixed SQL.** Read in full (migration 0022): hardcoded table array
  `['audit_log','collection_run']`, only user input is `months_ahead integer` (guarded `>= 0`),
  dynamic SQL via `format()` with `%I`/`%L` over catalog/date-derived values only. No user-input
  path into the definer surface.
- **(d) Verify-then-repair logic.** 0025 §3b: superuser path repairs unconditionally; cti_migrate
  path repairs only when it owns the function, else **verifies** (prosecdef + owner + worker
  EXECUTE) and raises a `RuntimeError` with an actionable "run the owner-side bootstrap first"
  message otherwise. The dev stack exercised the verify path live (`make migrate` stage 2 ran 0025
  as cti_migrate post-bootstrap, exit 0).
- **(e) EXECUTE grants exactly worker+migrate.** Live `pg_proc.proacl` =
  `{cti_migrate=X/cti_migrate, cti_worker=X/cti_migrate}` — no PUBLIC entry, no cti_api. As
  cti_api, `SELECT ensure_future_partitions(240)` → **42501** at the function gate.

**Permission matrix — reproduced in full** (fresh postgres:16 container, full 25-migration chain;
real SQLSTATEs captured; §Evidence #5):

| Operation | cti_api | cti_worker | cti_migrate |
|---|---|---|---|
| SELECT / INSERT / UPDATE / DELETE on tables | ok | ok | ok |
| Sequence USAGE+SELECT (platform sequences) | ok | ok | ok (owner) |
| INSERT via serial column (sequence USAGE end-to-end) | ok | ok | — |
| CREATE TABLE | **42501** | ok *(scope — F-03-02)* | ok |
| CREATE SCHEMA | **42501** | — | ok |
| TRUNCATE | **42501** | **42501** | ok (owner, CASCADE) |
| DROP TABLE | **42501** | **42501** | ok |
| ALTER TABLE | **42501** | **42501** | ok |
| Direct `PARTITION OF audit_log` | — | **42501** *(necessity proof)* | — |
| `ensure_future_partitions` EXECUTE | **42501** *(function gate)* | ok *(creates real partitions)* | ok |
| Role attributes | LOGIN; no superuser/createdb/createrole/replication | same | same |

Plus catalog truth: `audit_log`/`threat_actor`/`collection_run`/`audit_log_id_seq` + enum
`run_status` + function `set_row_updated_at` all owned by cti_migrate; default privileges verified
end-to-end (a post-migration owner-created serial table automatically carried DML + sequence grants
to api/worker — the "future migration tables stay readable" claim is empirically true).

**Red-state honesty — verified.** `1da0bd6` is test-only (`git show --stat`: two test files, 415
insertions, zero production files; `backend/app/core/db_roles.py` does not exist at that commit).
Re-executed the red unit state in a worktree at `1da0bd6`: **exit 2**,
`ImportError: cannot import name 'db_roles' from 'app.core'` — exactly the recorded failure. The
recorded integration red (10 failed, "scram anti-enumeration auth failures for the absent roles —
NOT the post-fix 42501 denials") matches the failure mechanism I demonstrated: connecting as an
absent role yields `InvalidPasswordError sqlstate=28P01`, never 42501 — so the red tests failed
because the roles were *absent*, the honest reason. (I did not re-create the absent-role state on
the shared test stack — dropping cluster roles is blocked by cross-DB ownership anyway; the
mechanism demonstration + the recorded "empty pg_roles" state is sufficient.)

**Bootstrap idempotency + the partial-state incident — verified, with the F-03-01 caveat.**
Throwaway container, CI-style synthetic creds: bootstrap #1 created all three roles from env
passwords; **password-non-reset proven with teeth** — rotated `cti_api`'s password out-of-band
(`ALTER ROLE`, not reflected in env), re-ran bootstrap twice: the rotated password **still works**
and the env password **still fails** → existing roles are never re-set. Two consecutive clean
re-runs: exit 0, "0 relation(s) transferred" (true no-op). Dev-stack re-run (`make migrate`,
existing volume): exit 0, same no-op output. Recovery from the partial state I induced (F-03-01
crash) worked once the offending relation was removed. A true SIGKILL-mid-run interruption test was
**not** attempted — racy and low-value versus the deterministic mid-run failure I reproduced
instead; noted honestly per brief.

**Three bootstrap scenarios — all reproduced.** (1) Fresh container: throwaway
postgres:16-alpine (same pinned digest), synthetic creds, bootstrap + full alembic chain → head
0025, complete surface. (2) Fresh DB / 0025-alone (CI-style, no bootstrap script): second
throwaway container, alembic as owner only → exit 0, roles + DEFINER function + ownership +
grants + pg_trgm all present from 0025 alone. (3) Existing volume: `make migrate` re-run on dev →
exit 0 (§ above).

**`make migrate` two-stage design — verified.** Profile gate: `docker compose config --services`
→ `api postgres redis worker` (no migrate); `--profile migrate` → migrate present. Plain
`docker compose up` can never start it. Stage 2 is the one-shot `migrate` service with `--build`
(P7-04 stale-image lesson honoured — the re-run rebuilt and the image was current). CI's
alembic-fresh path is untouched except the three synthetic env vars (diff-verified: +8 lines, all
in the workflow `env:` block, "ci-synthetic-role-pw-not-a-secret", never-reused precedent).

**Secrets handling — verified.** `.env.example`: placeholders only (`change-me-openssl-rand-hex-32`)
+ rotation + drill notes. Host `.env`: `-rw-------` (0600), carl-owned. gitleaks: full history
263 commits **no leaks found** exit 0; P9-03 commit range clean. No password in any log/stdout
path I could observe: bootstrap summary prints role names + counts only; the `make migrate`
transcript (captured) contains no secret; alembic logs no DSN. Error-message hygiene:
`validate_role_password`'s `ValueError` never echoes the offending value (probed).

**Password-validation charset — attacked.** 15 hostile inputs through `validate_role_password`:
`$do$` dollar-quote escape, bare `$`, newline, CR, unicode quote, NUL, backtick, double quote,
`%`/`@`/`:` (DSN delimiters) — **all rejected**; only benign values accepted (leading `/`, `-`,
`===`, 256-char alnum). The `$`-rejection is load-bearing: the generated SQL is dollar-quoted
(`$do$ … $do$`), and `$` is the only character that could break out of it. One nuance I checked
rather than assumed: `/` is technically not RFC-3986 userinfo-safe, but SQLAlchemy parses
`postgresql+asyncpg://cti_api:pa/ss@postgres:5432/db` correctly (password `pa/ss`, host
`postgres`) — verified empirically, and the RUNBOOK prescribes `openssl rand -hex 32` anyway.
No finding.

**Regressions — all re-run, all green** (exact counts in §Evidence): role unit 27, role integration
11, full unit tier 166, authz matrix 319, alembic-fresh 11, secrets suite 1, ruff/mypy(83)/bandit
exit 0, gitleaks exit 0. Frontend tiers not applicable (P9-03 touches no frontend file).

## Evidence (commands I executed, on this machine, 2026-12-16)

All exit codes captured explicitly (KI-018). Test-stack runs used the sanctioned path
(`POSTGRES_PORT=15432` via the Makefile targets); `tests/test_migrations.py` was **never** run
manually against the dev stack.

| # | Command / action | Result |
|---|---|---|
| 1 | `git log --oneline -15`; `git show --stat` for `1da0bd6` `f472a46` `7622756` `4ef4886` `4102f43`; `git show 1da0bd6:backend/app/core/db_roles.py` | all five commits present with claimed file sets; red commit = 2 test files / 415 insertions, **no production files**; `db_roles.py` absent at red ("exists on disk, but not in '1da0bd6'") |
| 2 | `pytest -q -m "not integration" tests/test_db_roles_sql.py` | **27 passed, exit 0** — matches "role unit 27" |
| 3 | `POSTGRES_PORT=15432 pytest -q -m integration tests/test_db_roles.py` | **11 passed, exit 0** — matches "integration 11" (includes the 0025 downgrade→re-upgrade round-trip) |
| 4 | Live `pg_roles` query on test stack (asyncpg, owner `cti_app`) | cti_api/cti_worker/cti_migrate: `rolcanlogin=True`, `rolsuper/rolcreatedb/rolcreaterole/rolreplication=False` for all three |
| 5 | Throwaway container `qa-p903-pg` (postgres:16-alpine pinned digest, port 25432, synthetic creds): bootstrap #1 → `alembic upgrade head` → full permission-matrix probe script (per-role connections, per-statement SQLSTATE capture) → catalog checks | bootstrap exit 0 (3 roles created from env passwords); alembic exit 0, `current` = `0025_least_privilege_db_roles (head)`; **matrix: 27/27 expectations matched** (§ table above — the one initial "FAIL" was my own post-migration probe sequence, explained and re-verified against platform sequences: api/worker True/True on all, cti_migrate owner-implicit); `pg_trgm` present; definer call created `audit_log_2028_01` + `collection_run_2028_01` owned by cti_migrate; `proacl={cti_migrate=X/cti_migrate,cti_worker=X/cti_migrate}`; `proconfig={search_path=public, pg_temp}` |
| 6 | Idempotency with teeth (same container): `ALTER ROLE cti_api PASSWORD 'rotated-out-of-band-pw'` → bootstrap re-run ×2 → connect as cti_api with both passwords | rotated password **works** after re-runs; env password **fails** (never re-set); both re-runs exit 0 with "0 relation(s) transferred"; container removed afterwards |
| 7 | **F-03-01 reproduction**: create `qa_probe (id serial …)` in public → bootstrap re-run; then `pg_depend` deptype diagnosis; then `ALTER TABLE … OWNER TO cti_migrate` + sequence-owner check | bootstrap **exit 1**: `FeatureNotSupportedError: cannot change owner of sequence "qa_probe_id_seq" … linked to table "qa_probe"`; pg_depend: serial = deptype **`'a'`**, identity (`qa_id_probe_id_seq`) and `audit_log_id_seq` = **`'i'`**; after table transfer the serial sequence's owner followed automatically (`cti_migrate`) — confirming the exclusion-both-deptypes fix direction |
| 8 | Throwaway container `qa-p903-pg2` (port 25433, CI-style synthetic creds): `alembic upgrade head` as owner **with no bootstrap script**, then catalog checks | exit 0; 0025-alone produced the full surface: 3 roles (all non-super attrs), fn `prosecdef=True owner=cti_migrate` + pinned search_path + narrowed ACL, `audit_log`/`threat_actor`/`audit_log_id_seq` owned by cti_migrate, schema CREATE api=False/worker=True/migrate=True, DML for all, pg_trgm present. Container removed |
| 9 | `make migrate` re-run on dev stack (existing volume, full log captured) | **exit 0**; stage 1: "role …: already exists (password NOT re-set)" ×3, "0 relation(s) transferred"; stage 2: one-shot `migrate` container ran alembic as cti_migrate (DB already at head → no-op); no secrets anywhere in the transcript |
| 10 | Red-state reproduction: `git worktree add /tmp/qa_p903/red-wt 1da0bd6` → `pytest -q tests/test_db_roles_sql.py` (main venv); absent-role connect probe against test stack | unit: **exit 2**, `ImportError: cannot import name 'db_roles' from 'app.core'`; absent-role connect: `InvalidPasswordError sqlstate=28P01` (scram anti-enumeration — the recorded red failure mode, *not* 42501). Worktree removed |
| 11 | Full unit tier: `pytest -q -m "not integration" --cov=app` + `coverage report --include='*db_roles*' --show-missing` | **166 passed, 619 deselected, exit 0**; `app/core/db_roles.py` **98%** (1 miss = line 101, defensive no-`.env` branch) — coverage claim re-executed |
| 12 | `make alembic-fresh`; `make authz-matrix` (sanctioned targets, test stack) | alembic-fresh **11 passed, exit 0**; authz-matrix **319 passed, exit 0** |
| 13 | `ruff check --no-cache app scripts tests`; `mypy`; `bandit -c pyproject.toml -r app -q`; `pytest -q tests/test_no_committed_secrets.py` | ruff **exit 0** ("All checks passed!"); mypy **exit 0** (83 source files); bandit **exit 0** (informational unused-nosec warnings only); secrets suite **1 passed, exit 0** |
| 14 | `gitleaks detect --source . --redact`; `gitleaks git file://. --log-opts='cf0014d..4102f43'` | full history: **263 commits scanned, no leaks found, exit 0**; P9-03 range: **exit 0** |
| 15 | `docker compose config --services` vs `--profile migrate config --services` | base: `api postgres redis worker` (migrate **absent**); with profile: migrate **present** — profile gate works |
| 16 | `ls -l .env` | `-rw-------` (0600), carl:staff |
| 17 | Password-charset attack: 15 hostile inputs through `validate_role_password`; error-message leak probe; `sqlalchemy.engine.make_url` with `/` in password | all hostile inputs **rejected** (incl. `$do$` escape, NUL, CR, DSN delimiters); error message does **not** contain the secret; SQLAlchemy parses `pa/ss` password correctly (host/database intact) |
| 18 | Dev-stack coherence check (post-stamp divergence): fn state + per-role privileges + ownership of all relations/types as owner; `alembic_version` | fn `prosecdef=True owner=cti_migrate search_path pinned`, ACL worker+migrate only; api: no schema CREATE, DML yes, TRUNCATE no, fn EXECUTE **False**; worker: schema CREATE yes, TRUNCATE no, fn EXECUTE yes; migrate: everything; **zero** relations or user-defined types left un-owned by cti_migrate; `version_num = 0025_least_privilege_db_roles` (head) |
| 19 | Live wiring proof (independent of orchestrator's): `docker exec … printenv DATABASE_URL` (user component only, redacted); `curl readyz` | api container DSN user = **cti_api**, worker = **cti_worker**; `readyz` = **200** |
| 20 | `grep -rn 'serial\|GENERATED.*IDENTITY' migrations/versions/*.py` | only `0002_audit.py:36` `id bigint GENERATED BY DEFAULT AS IDENTITY` — no serial columns in platform history (F-03-01 latency basis) |

Scratch artifacts removed: both throwaway containers (`docker rm -f`), red worktree,
`/tmp/qa_p903` helper scripts, scratch coverage files. Environment left as found: dev stack
`threatactors` up and healthy (api/worker/redis/postgres), test stack `threatactors-test`
(15432/16379) up, dev DB at head, test-stack roles present (the round-trip test's re-upgrade
restored them). Working tree clean apart from this review doc.

## Verdict

**REJECT** — one Major finding, F-03-01.

Rationale: the acceptance row requires "role bootstrap idempotent", and the bootstrap's
ownership-transfer step crashes deterministically — leaving partial state and stalling
`make migrate` — on any database containing a serial-column sequence, which is a reachable state
(worker schema CREATE, future migrations, manual DDL) and is precisely the failure class the
implementer's own dev-stack incident demonstrated. The committed exclusion filter heals only the
`'i'` (identity/OWNED-BY) half of that class; serial sequences (`'a'`) slip through. The fix is one
line (`deptype IN ('i', 'a')`, shared by the transfer and restore paths) plus a pinning test — the
existing unit assertion does not block it.

Everything else meets or exceeds the bar, and I want that on the record too: the headline
DEFINER change is sound on all five scrutiny axes (necessity proven both ways against real
PostgreSQL), the permission matrix reproduces 100% with real 42501s, the red state is honestly
accounted for, idempotency and password-non-reset are proven with teeth, all three bootstrap
scenarios reproduce, the two-stage `make migrate` works end-to-end and is profile-gated, secrets
handling survives a direct attack on the charset validator, and every regression tier and gate I
re-ran is green with echoed exit codes. The post-stamp 0025 divergence is resolved empirically
(dev catalog == final 0025 output; fresh DBs get everything from 0025 alone).

**What flips this to ACCEPT:** F-03-01 fixed (one line + pinning test, red→green per AGENTS.md §2)
and the role unit + integration suites re-run green. F-03-02 (worker schema-CREATE scope) is a PM
decision, not a gate. P9-04 may dispatch after the F-03-01 remediation lands — it does not depend
on this finding.
