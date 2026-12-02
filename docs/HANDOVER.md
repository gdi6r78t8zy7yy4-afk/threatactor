# Handover — Phase 3 complete (2026-12-02)

Supersedes nothing; earlier phase evidence lives in `docs/TASKS.md` History and
`docs/TEST_RESULTS.md`. All reviews/acceptances are self-reviewed per ADR-013.

## Where we are

| Phase | State |
|---|---|
| 0 — Organisation | DONE (PM close-out 2026-11-30) |
| 1 — Foundation | DONE — auth/RBAC/audit, compose infra, CI (`make ci` = single source of gate truth), coverage floors |
| 2 — Actor management | DONE — actor/evidence/assessment domain + APIs + UI, supersede lineage, protected scopes |
| 3 — Ingestion | DONE — connector core + ATT&CK v20 / CISA KEV+advisories / NVD+EPSS / MISP / TAXII foundation; merge queue; health UI |
| 4 — Analytical engine | NEXT (see ROADMAP §Phase 4 for scope/acceptance) |

## Phase 3 essentials for the next engineer

- **Runner discipline:** `run_connector` (`app/connectors/runner.py`) is the only sanctioned
  execution path; every run writes exactly one terminal `collection_run` state. New connectors
  register in `app/connectors/registry.py`; missing operator config must raise
  `ConnectorNotConfiguredError` (→ HTTP 409), never silently skip.
- **Idempotency:** evidence rows carry `external_ref` (`<connector>:<key>`, unique NULL — ADR-016);
  catalog tables use natural-key version-guarded upserts. Re-runs must create zero duplicates —
  every connector has a re-run test proving it.
- **ATT&CK is pinned** to release tag v20.0 (ADR-015). Upgrading = deliberate repo change + fixture refresh.
- **Entity resolution never auto-merges** (ADR-017): candidates carry JSONB rule evidence;
  approve archives the loser and snapshots moved rows for revert. Merge/revert changes must keep
  the snapshot complete — service-tier tests in `tests/test_entity_merge_service.py` are the contract.
- **Test infra:** global hermetic DNS stub in `backend/tests/conftest.py` resolves non-local
  hostnames to a fixed IP but passes IP literals and localhost through (Redis/Postgres depend on
  this — do not break it). Live smokes use `skip_without_dns` + `skip_on_unavailable`: skip only
  when egress is absent, fail hard on bad data. Each integration test module uses its own Redis DB number.
- **Authz manifest:** any new route requires regeneration (`scripts/gen_authz_manifest.py`, synthetic-env
  invocation documented in TASKS History) + explicit declaration; the matrix suite blocks undeclared drift.

## Health at close-out

Backend: 357 tests passed / 3 skipped (live smokes when egress down). ruff/mypy/bandit clean.
Coverage gate PASS — overall 92.25%, services 89.41%, connectors 94.09%.
Frontend: 42 vitest passed, logic coverage 96.05%; tsc/oxlint/build clean.
Open minors: KI-004..KI-011, KI-014 (weights FK → Phase 4), KI-015 (coverage attribution artifact). No open criticals.

## Known gaps / next-phase hooks

- Manual triggers execute inline in the request; move to arq queue if runs outgrow request timeouts (Phase 4/6 worker work).
- TAXII is client foundation only — no persistence path yet.
- `assessment.weights_version` FK + weight-set registry land with Phase 4 scoring (KI-014).
