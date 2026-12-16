# Phase 9 wave-1 batched QA review — P9-01 / P9-02 / P9-06 (2026-12-16)

Independent review by the qa-security-engineer subagent (ADR-027 pipeline; batched per the
sequential-dispatch directive — three tasks, one review session, per-task verdicts). I did not
write any of the code or docs under review. Every load-bearing claim was re-executed myself;
commands and raw results are in §Evidence. Review pinned to `be13642` (branch `main`, clean tree).

Commits under review:

- **P9-01** (docs): `2204641` — ADR-028 production go-live target architecture.
- **P9-02** (TLS edge): red `1e04756` → green `3395a20` → orchestrator folds `d8a0c6c` (Makefile),
  `306dfab` (docs).
- **P9-06** (provisioning CLI): red `e80d35b` → green `7ce6646` → lint `2f0d7e7` → interactive-coverage
  `999e1ff` (flagged deviation) → orchestrator fold `be13642` (docs).

## Verdicts

| Task | Verdict | Findings |
|---|---|---|
| P9-01 | **ACCEPT** | none |
| P9-02 | **ACCEPT_WITH_MINORS** | F-02-01, F-02-02 (Minor) |
| P9-06 | **ACCEPT_WITH_MINORS** | F-06-01, F-06-02, F-06-03 (Minor) |

No Critical or Major findings. The three Minors on P9-06 are consistency/test-strength items on an
otherwise sound production access path; none gates PM acceptance, but F-06-01 (email-validation
divergence) is the one I would fix soonest — it is a one-liner and it is exactly the class of
problem the implementer already fixed once for the password minimum.

## Findings

| ID | Severity | File:line | Issue | Suggested fix |
|---|---|---|---|---|
| F-06-01 | Minor | `backend/app/cli.py:70-74` | CLI email validation is **looser than the login boundary**. `LoginRequest.email` is pydantic `EmailStr` (`backend/app/schemas/auth.py:9`); the hand-rolled CLI check (non-empty, ≤254, no whitespace, exactly one `@`) accepts 8/13 probe addresses that `EmailStr` rejects — reproduced: `a@b`, `user@example..com`, `user@localhost`, `user@exa\u200bmple.com` (zero-width space — `isspace()` is False), `user@-bad.com`, `user@bad-.com`, `.user@e.com`, `user.@e.com`, `user@e.com.`. Consequence: an admin can provision an account that can **never log in** (422 at `/auth/login`). No security impact — inert account, operator-initiated, no bypass — but it undercuts the purpose of the production provisioning path, and the `MIN_PASSWORD_LEN = 8` comment ("Mirrors LoginRequest", `cli.py:40`) shows the parity principle was recognised for passwords but not applied to email. The test suite does not pin CLI↔login email parity either. | Validate with the same boundary object the login uses — e.g. `TypeAdapter(EmailStr).validate_python(email)` inside `validate_provision_inputs` (pydantic is already a dependency) — or document the divergence explicitly. Add 2-3 of the divergent cases to `test_bad_email_rejected`. |
| F-06-02 | Minor | `backend/tests/test_cli_create_user.py:299`, (absent exit-4 test) | Two exit-code pinning gaps. (a) `test_existing_user_refused_no_duplicate` asserts `again.returncode != 0` — the documented exit-3 contract (`cli.py:47`, RUNBOOK) is not pinned; an implementation returning 1 or 4 for "exists" would still pass (the `"exists"` substring check partially compensates). (b) The **exit-4 path** (user created, audit INSERT failed — `cli.py:159-165`) has no test at all; it is the traceability-gap signal operators are told to act on. The code path is correct by reading (bare `except Exception` → stderr warning → exit 4, engine disposed in `finally`), and inducing a real audit failure in the integration tier is awkward — but an untested exit code is an unpinned contract. | Assert `again.returncode == 3`. For exit 4: a unit-tier test that monkeypatches `auth_service.audit` to raise and asserts `EXIT_AUDIT_FAILED` + the stderr wording (the impl imports `audit` inside the function, so patch `app.services.auth_service.audit`). |
| F-06-03 | Minor (pre-existing) | `backend/app/cli.py:204` | The seed-users production guard compares `os.environ.get("ENVIRONMENT", "local") == "production"` **exactly**, while the sibling seeder `backend/scripts/seed_demo.py:200` normalises (`.strip().lower()`). A CLI invocation with `ENVIRONMENT=Production` + a production `DATABASE_URL` would seed demo users that `seed_demo.py` would refuse. Exposure is minimal — the app itself refuses to start with a non-literal `environment` value (`config.py:34`, case-sensitive `Literal`), so the scenario needs a mis-set CLI env plus a direct CLI run against the prod DB — and the guard is **pre-existing** (P9-06 only refactored it into `_seed_users_command()`; behaviour preserved, verified). Noted because P9-06 is the task that formalised the production provisioning story. | Normalise like `seed_demo.py`: `os.environ.get("ENVIRONMENT", "local").strip().lower() == "production"`. |
| F-02-01 | Minor | `scripts/proxy-smoke.sh:214-250` | Check 8 (KI-007) has teeth against the bugs that matter (leftmost-keying → the 7th request with a different forged XFF would mint a fresh bucket and fail; no limiter → the 6th would be 401 not 429), but it **cannot distinguish "Caddy appends the real client IP to XFF" from "XFF absent entirely"** — with `TRUSTED_PROXY_HOPS=1` and no XFF header, `_refresh_rl_key` fails closed to the socket IP (`backend/app/api/v1/auth.py:96-97`), which is also a single shared bucket, so all assertions pass either way. The security property (forged XFF cannot mint buckets) holds under both behaviours, so this is a test-coverage nuance, not a hole. The stronger evidence — direct Redis observation of the actual key — is what TEST_RESULTS cites, and I reproduced it independently (§Evidence #5): after two *different* forged XFFs, exactly one key exists, `refresh:rl:192.168.65.1` (the host-gateway IP Caddy reports); neither 9.9.9.9 nor 8.8.8.8 appears. | Optional: add one assertion that the live XFF chain seen by the API ends with the Caddy-reported IP (e.g. one request to a debug-free endpoint is not available — simplest is to keep the Redis observation as a RUNBOOK-documented manual check, which TEST_RESULTS already treats as the proof). |
| F-02-02 | Minor | `scripts/proxy-smoke.sh:146` | The HSTS assertion checks only that the header is *present* and contains `max-age` — not the value. A misconfigured edge (e.g. `max-age=5`) would pass. The Caddyfile (`Caddyfile:25`) sets the correct `max-age=31536000; includeSubDomains` and I read it, but the live header value is unasserted. Same class for the three app-header checks (substring-only, lines 147-149) — acceptable there since they pin middleware behaviour, not policy values. | Tighten to `grep -Eiq "^Strict-Transport-Security:.*max-age=31536000"` (or assert `includeSubDomains` too). |

### Graded trade-offs and deviations (no finding — recorded for PM)

- **P9-02 · Caddy root-user trade-off — graded acceptable (Minor residual).** `docker-compose.prod.yml:41-44`
  and the RUNBOOK both record it honestly. The upstream `caddy:2-alpine` image ships root-only
  (`/data` root-owned); the container is single-purpose, Docker-sandboxed, and mounts only the
  read-only Caddyfile plus two named volumes — no host bind mounts, no host network. Confirmed
  `User=` empty (root) on the running container. Hardening (user-mapping or init-chown sidecar) is a
  reasonable later-cycle item, not a go-live blocker for an MVP edge.
- **P9-02 · `ENVIRONMENT: production` hardcoded in the overlay — graded correct.** Running
  base+overlay *is* the production configuration by definition (overlay comment `:23-25`); the
  base `.env` stays authoritative for base-only runs. Parameterising it (`${ENVIRONMENT:-...}`)
  would reintroduce a "forgot to set it" failure mode in exactly the file whose purpose is to be
  production. Fail-closed hardcode is the right call; recorded as a deviation in TASKS.
- **P9-02 · smoke-test harness fix (`3395a20`, `{{if $cs}}`)** — legitimate: docker reports
  EXPOSEd-but-unpublished ports (backend `EXPOSE 8000`) with a null binding list; the fix skips
  them without weakening the "worker publishes no HOST ports" assertion. Verified by reading the
  diff and by the live run (worker correctly reported as publishing nothing).
- **P9-06 · `999e1ff` deviation (getpass tests added post-feat, pass immediately)** — honestly
  flagged in the commit message and TASKS row; the non-tty-refusal and env-var paths *were*
  red-first (verified: `e80d35b` predates `resolve_password`/`validate_provision_inputs` entirely).
  The three added tests assert real behaviour (match → password returned; mismatch → `CliUsageError`;
  empty → `CliUsageError`) via monkeypatched `getpass` — they have teeth. Acceptable deviation.
- **P9-06 · two-transaction create+audit non-atomicity — graded acceptable.** `create_user` opens
  its own `engine.begin()` transaction (`auth_service.py:59`); making create+audit atomic would
  require refactoring the shared service for a low-frequency operator path. The *observable* failure
  mode (audit INSERT raises) is handled explicitly: stderr warning + exit 4 (`cli.py:152-165`) —
  the account is never silently unaudited. The unobservable window (process killed between the two
  commits) is inherent to any two-step design and tiny here. Recorded as a deviation in TASKS;
  traceability design itself verified against the DDL below.
- **P9-06 · `cli.py` subprocess-coverage 34%** — pre-existing pattern for CLI code, outside the
  coverage-floor scope per the TASKS row; the full `make ci` coverage gate at phase close is the
  arbiter. Not re-run here (per brief).

### Checked and found sound (no finding)

**P9-01 — ADR-028**

- All six user decisions are traceable to numbered decision clauses: single host + Caddy overlay,
  proxy-only public ports (1); RPO ≤24h / RTO ≤4h *estimate* explicitly labelled rehearsal-verified
  in P9-08, not assumed (2); restic encrypted off-host to S3-compatible with restore-from-S3 as the
  acceptance proof and MinIO as the no-credentials test target (3); manual-check monitoring with a
  **recorded revisit trigger** (multi-operator / SLA / data-loss incident) and honest "conscious
  residual" framing (4); daily arq-cron ingestion with ATT&CK version bumps staying manual per
  ADR-015 (5); least-privilege DB roles `cti_api`/`cti_worker`/`cti_migrate` (6); secrets env-only
  0600, no secrets manager for MVP recorded as future hardening (7). Deploy-time prerequisites
  (domain+DNS, S3 endpoint, host access) listed as inputs, not code.
- KI cross-references verified against the register: KI-003's wontfix note explicitly defers the
  fix to "P1-03 role creation … once per-service DB roles exist" (`KNOWN_ISSUES.md:31-33`) —
  ADR-028 decision 6 closing that note via P9-03 is consistent; KI-020's recorded residual
  ("off-host copies + alert wiring") is exactly what decisions 3-4 address; KI-021's "fold into
  next scheduled-backup.sh touch" matches decision 3's parenthetical.
- Consistency with what P9-02 actually delivered: overlay pattern, Caddy choice, proxy-only-public,
  `TRUSTED_PROXY_HOPS` semantics, and deploy-time-input handling all match the implementation
  (verified below). No contradictions found between ADR and code.

**P9-02 — TLS edge**

- **21/21 smoke PASS reproduced** (exit 0, my own run — §Evidence #2), including full certificate
  verification with no `-k` anywhere in the script (internal-CA root extracted from the container
  for the localhost site; `CURL_TLS` array, `proxy-smoke.sh:83-99`).
- **KI-007 end-to-end independently reproduced** beyond the script: after 5 edge POSTs with forged
  `XFF: 9.9.9.9` and 2 more with `XFF: 8.8.8.8` (401×5 then 429×2 observed), Redis holds exactly
  one key — `refresh:rl:192.168.65.1`, the host-gateway IP Caddy reports as the rightmost XFF
  entry (§Evidence #5). The app-side keying (`auth.py:88-97`) takes `parts[-hops]` only after the
  whole chain parses as IP literals, falling back to the socket IP otherwise (fail closed) — a
  malformed forged chain cannot escape the bucket either.
- **Only the proxy binds public ports** — `docker inspect` on the live proxy: exactly `0.0.0.0:80`,
  `[::]:80`, `0.0.0.0:443`, `[::]:443`, nothing else (§Evidence #6). Caddy admin API (2019) is
  container-internal only: `curl http://127.0.0.1:2019/config/` from the host is refused
  (exit 7), while the in-container healthcheck path answers — healthcheck valid, admin not
  exposed. Base services confirmed loopback-only in the same run (smoke check 6).
- **Base `docker-compose.yml` ZERO changes** — `git diff 236b9d5..be13642 -- docker-compose.yml`
  is empty (§Evidence #3); the task's four commits touch only `scripts/proxy-smoke.sh`,
  `Caddyfile`, `docker-compose.prod.yml`, `.env.example`, `Makefile`, and docs (per-commit
  `--stat` verified).
- **Base-stack regression intact** — `scripts/compose-smoke.sh` 7/7 PASS exit 0 on the restored
  dev stack (§Evidence #8); dev stack left healthy (all four services healthy, `healthz` 200).
- **Digest pin real** — `docker image inspect caddy:2-alpine@sha256:003a9780…` resolves and
  matches the pin in `docker-compose.prod.yml:45` (§Evidence #4).
- **Secrets hygiene** — `.env.example` additions (`:50-62`) are placeholders/comments only;
  gitleaks over full history: 252 commits, no leaks, exit 0 (§Evidence #7); shellcheck on
  `proxy-smoke.sh` exit 0 (§Evidence #7). Overlay hardcodes no secrets; `CORS_ORIGINS` default
  `[]` is valid JSON for pydantic-settings (the empty-string crash mode is called out in the
  overlay comment `:28-29`).
- **Makefile targets correct** — `$(COMPOSE)` includes `-f docker-compose.yml` (`Makefile:5`), so
  `prod-up`/`prod-down` merge base+overlay as documented; `prod-down` carries the never-`-v`
  warning; ACME/CA state persists in named volumes across plain `down` (comment `:59-61` +
  RUNBOOK ops notes).
- **Caddyfile** — HSTS one year + includeSubDomains, preload deliberately omitted with rationale
  (`:12-13`); app security headers pass through untouched and are asserted live; `reverse_proxy
  api:8000` stays on the compose network (no host hop); site address is a deploy-time env input
  with the localhost/internal-CA verification mode documented.

**P9-06 — provisioning CLI**

- **Vocabularies match the DB exactly** (the brief's core question): `VALID_ROLES =
  ("admin","analyst","reader")` ≡ `user_role` enum (`0001_auth.py:33`); TLP clearances come from
  `tlp._RANK` keys `{CLEAR,GREEN,AMBER,RED}` (`tlp.py:17`) ≡ `tlp_marking` enum
  (`0001_auth.py:34`) — case-sensitive exact membership, so `clear`, `RED␣`, `PINK`, `TOPSECRET`
  are all refused (unit-tested, `test_cli_create_user.py:110-115`). `--role` additionally has
  argparse `choices` — double gate. Whitespace/unicode tricks against role/clearance cannot slip
  through (no normalisation is applied before the membership check, so any deviation fails).
- **Password handling clean**: never argv (no `--password` flag exists; `test_cli_never_accepts_
  password_argument` pins the help text); env var `CTI_CREATE_USER_PASSWORD` or getpass+confirm;
  non-tty without env → clear exit-2 refusal, never a hang. Plaintext never reaches stdout
  (integration assertion `:246`), never reaches the audit row (details carry email/role/clearance/
  actor only — `cli.py:156-157`), and hashing goes through the existing argon2id service
  (`$argon2id$v=19$m=65536,t=3,p=4` — verified by direct call). Parameterised SQL throughout;
  bandit clean.
- **Password minimum 8 = exact login parity**: `LoginRequest.password` is
  `min_length=8, max_length=256` (`schemas/auth.py:10`) and `cli.py:41-42` mirrors both bounds.
- **Race backstop proven live**: unique constraint `u_users_email` exists (`0001_auth.py:57`);
  two truly concurrent `create-user` runs for the same email produced exactly one user row, one
  exit 0, one exit 3 with the refusal message, no traceback (§Evidence #11); the winner's audit
  row was written correctly (`actor_user_id` NULL, `details.actor='cli:race-probe'`), and I
  cleaned up the probe rows afterwards.
- **Audit design honest and migration-free**: `audit_log.actor_user_id` is a nullable uuid FK
  (`0002_audit.py:38`) — the CLI records `actor_user_id=None` and `details.actor='cli:<os-user>'`
  (from `USER`/`USERNAME`/`LOGNAME` → `getpass.getuser()` → `"unknown"`), which is the truthful
  representation of a non-user actor; integration test asserts all of it (`:264-291`). The
  `(action, created_at)` index (`0002_audit.py:55`) keeps the rows queryable as the comment claims.
  Forgery note: `details.actor` reflects the OS user *as claimed by the invoking environment* —
  anyone able to run the CLI can set `USER` arbitrarily, but that actor already holds the DB
  credentials and could write audit rows directly; the row is a traceability record, not a
  security boundary. Acceptable as designed.
- **TDD order verified**: at red commit `e80d35b`, `cli.py` has no `create-user` command
  (argparse `choices=["seed-users"]` only) and none of `validate_provision_inputs` /
  `resolve_password` / `EXIT_EXISTS` / `PASSWORD_ENV_VAR` (grep: zero matches) — the 24 red test
  cases (17 unit + 7 integration, parametrize arithmetic reconciles: 15 defs → 17 unit cases)
  could only fail. Green `7ce6646` follows; lint `2f0d7e7`; deviation `999e1ff` flagged in its own
  message.
- **Seed-users production refusal intact**: `test_seed_demo.py` 7/7 green (§Evidence #10) and the
  integration-tier test `test_dev_seeder_still_refuses_production` passes; the guard was
  preserved verbatim through the refactor (diff-checked against `7ce6646~1`).
- **Gates re-run clean**: ruff 0 (all checks passed), mypy 0 (82 files), bandit 0 (warnings
  only), unit tier of the new file 20 passed, integration 7 passed on the threatactors-test stack,
  full unit tier 118 passed — every exit code echoed (§Evidence #9).
- **RUNBOOK claims verified against code**: the api-token issuance section matches the real routes
  (`api_tokens.py`: POST/GET/DELETE under `/api/v1/api-tokens`, all `require_roles("admin")`,
  CSRF-gated, 201 with plaintext-once semantics) and the provisioning section matches the CLI's
  actual exit codes, env var, and audit design.

## Evidence (commands I executed, on this machine, 2026-12-16)

All exit codes captured explicitly; no tail-truncated output accepted as proof (KI-018 lesson).

| # | Command / action | Result |
|---|---|---|
| 1 | `git log --oneline -25`, `git status --short`, per-commit `git show --stat` for all 10 commits under review | tree clean on `main`; every cited commit present with the claimed file sets; `2204641` = DECISIONS.md + TASKS.md; `e80d35b` test-only; `7ce6646` = cli.py + tests |
| 2 | `scripts/proxy-smoke.sh` (brought base+overlay up with `--wait`, ran all checks) | **21 PASS / 0 FAIL, "PROXY SMOKE OK", exit 0** — reproduces the claimed 21/21 |
| 3 | `git diff 236b9d5..be13642 --stat -- docker-compose.yml` | **empty** (zero changes to base compose across the whole wave), exit 0 |
| 4 | `docker image inspect caddy:2-alpine@sha256:003a9780…` | resolves; `RepoDigests` = `caddy@sha256:003a9780…` — pin matches the pulled image |
| 5 | KI-007 direct observation: flush `refresh:rl:*`; 5× `POST /auth/refresh` via `https://localhost` with forged `XFF: 9.9.9.9`; 2× with `XFF: 8.8.8.8`; then `redis-cli keys 'refresh:rl:*'` | statuses `401 401 401 401 401 429 429`; **exactly one key: `refresh:rl:192.168.65.1`** — neither forged IP present; forged XFF cannot mint buckets through the edge |
| 6 | `docker inspect` proxy container ports + `curl http://127.0.0.1:2019/config/` from host + in-container `wget` of the same URL | proxy binds only `0.0.0.0/[::]:80` and `:443`; host curl to admin API **refused** (exit 7); in-container admin reachable (healthcheck valid) |
| 7 | `shellcheck scripts/proxy-smoke.sh`; `gitleaks git` (full history) | shellcheck exit **0**; gitleaks: 252 commits scanned, **no leaks found**, exit **0** |
| 8 | `docker compose -f docker-compose.yml -f docker-compose.prod.yml down` (no `-v`) → `docker compose up -d --wait` → `scripts/compose-smoke.sh` | down exit 0; dev stack restored **all 4 services healthy**; compose-smoke **7/7 PASS, exit 0**; final `healthz=200` |
| 9 | P9-06 gates + tiers: `ruff check app tests scripts --no-cache`; `mypy app --no-incremental`; `bandit -q -r app`; `pytest tests/test_cli_create_user.py -m "not integration"`; `POSTGRES_PORT=15432 REDIS_PORT=16379 pytest tests/test_cli_create_user.py -m integration`; full `pytest tests/ -m "not integration"` | ruff **exit 0** ("All checks passed"); mypy **exit 0** (82 files); bandit **exit 0** (nosec warnings only); unit **20 passed, 7 deselected, exit 0**; integration **7 passed, exit 0**; full unit tier **118 passed, 608 deselected, exit 0** — all match the claimed counts |
| 10 | `pytest tests/test_seed_demo.py -q` | **7 passed, exit 0** — production refusal intact |
| 11 | Concurrent race probe: two simultaneous `python -m app.cli create-user --email race-probe@example.com --role reader` (minimal env, `USER=race-probe`), then SQL count + audit-row check + cleanup | A exit **0** (created), B exit **3** ("already exists — refusing to overwrite"); **1** user row; audit row `user.created`, `actor_user_id` NULL, `details.actor='cli:race-probe'`; probe rows deleted afterwards (count 0) |
| 12 | Email-divergence probe: CLI `validate_provision_inputs` vs pydantic `EmailStr` over 13 addresses | **8 divergences** — CLI accepts `a@b`, `user@example..com`, `user@localhost`, `user@exa\u200bmple.com`, `user@-bad.com`, `user@bad-.com`, `.user@e.com`, `user.@e.com`, `user@e.com.` (see F-06-01); whitespace/multi-@/oversize cases rejected by both |
| 13 | `git show e80d35b:backend/app/cli.py \| grep validate_provision_inputs\|resolve_password\|EXIT_EXISTS\|PASSWORD_ENV_VAR`; red-test parametrize count | **zero matches** at red commit (command + validators absent → 17 unit failures genuine); 15 test defs at red → 17 unit + 7 integration = 24 cases ✓ |
| 14 | `hash_password('test-pw-123')` direct call; `grep` cli.py for password in audit/stdout paths | `$argon2id$v=19$m=65536,t=3,p=4…` via the existing auth service; password absent from audit details and success output (code-read + test `:246`) |
| 15 | Cross-reads: `0001_auth.py` (enums + `u_users_email`), `0002_audit.py` (nullable actor FK + action index), `tlp.py:17` (`_RANK`), `schemas/auth.py:8-10` (LoginRequest), `config.py:34` (Literal environment), `KNOWN_ISSUES.md` KI-003/020/021, `api_tokens.py` routes, RUNBOOK P9-02/P9-06 sections | all cited claims verified against source (see "Checked and found sound") |

Environment left as found: dev stack `threatactors` up and healthy (overlay torn down with plain
`down`, volumes preserved); test stack `threatactors-test` (15432/16379) still up for the PM
session. `make ci` not run per brief (orchestrator runs it at phase close).

## Verdicts (per task)

**P9-01 — ACCEPT.** ADR-028 is internally consistent, traces every user decision to a numbered
clause, keeps honest labels on estimates (RTO) and residuals (monitoring, no secrets manager), and
its KI cross-references check out against the register. No contradictions with what P9-02
delivered — the ADR's topology, overlay pattern, port posture and proxy-hops semantics are exactly
what the implementation and smoke script prove. Docs-only, TDD-exempt as declared.

**P9-02 — ACCEPT_WITH_MINORS.** Every load-bearing claim reproduced: 21/21 smoke exit 0, KI-007
proven end-to-end by direct Redis observation (single bucket, Caddy-reported IP, forged XFFs
ignored), digest pin real, proxy the only public surface (admin API host-unreachable), base compose
untouched, base regression 7/7, gitleaks+shellcheck clean, dev stack healthy afterwards. The two
Minors (F-02-01 check-8 blind spot, F-02-02 HSTS value unasserted) do not weaken any acceptance
criterion — the Redis observation and the Caddyfile cover them — and neither gates PM acceptance.
The root-user and `ENVIRONMENT=production` trade-offs are graded acceptable and honestly recorded.

**P9-06 — ACCEPT_WITH_MINORS.** The production access path is solid where it matters: vocabularies
match the DB enums exactly, password handling has no argv/log/audit leak, argon2id via the existing
service, race backstop proven live under true concurrency, audit design honest (NULL FK + labeled
details) and migration-free, TDD order genuine, all gates and tiers re-run green with exit codes.
The three Minors are consistency/test-strength items: F-06-01 (email looser than `EmailStr` →
accounts that can never log in — fix soonest, one-liner), F-06-02 (exit-3 not pinned to `== 3`;
exit-4 path untested), F-06-03 (pre-existing case-sensitive seed guard vs `seed_demo.py`'s
normalisation). The flagged `999e1ff` deviation and the two-transaction design are graded
acceptable as recorded. None of the findings gates PM acceptance; I recommend F-06-01 and the
exit-code pinning be picked up as a small follow-up before or alongside P9-08 (rehearsal), since
the rehearsal will exercise exactly this path.