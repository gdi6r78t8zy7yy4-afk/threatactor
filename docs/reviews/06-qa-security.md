# Review 06 — QA/Security: Phase 0 Design (final architecture review)

Reviewer: qa-security-engineer · Date: 2026-11-30 · Scope: AGENTS.md §3/§4/§6, ARCHITECTURE.md §6/§8, DEVELOPMENT_STANDARDS.md §6
Note: Phase 0 is design-only; no code exists, so no test re-runs were possible. This review gates Phase 1 on the artefacts as written.

## Judgements

1. **Security architecture (ARCHITECTURE.md §6):** directionally correct but under-specified in four places that matter for a sensitive-CTI store: auth mode is unresolved, TLP has no enforcement point, audit scope is middleware-only, and connector hardening (SSRF/hostile data) is absent from the architecture entirely.
2. **Quality gates (DEVELOPMENT_STANDARDS.md §6; AGENTS.md §3/§4):** the human pipeline (QA blocks Critical/Major → PM sets DONE) is sound, but it is enforced only by convention. Nothing mechanically proves tests ran or that security checks passed, so weak work *can* reach DONE if evidence is thin and the reviewer trusts claims.
3. **Testing architecture (§8):** covers API/frontend/connectors-happy-path; silent on workers/jobs, migrations, authz-matrix as a first-class suite, and canvas/SVG rendering. TEST_STRATEGY.md "lands Phase 1" — it must land *before* Phase 1 code (TDD §2 requires cases before implementation).
4. **Verdict: REJECT-AS-GATE** — design is implementable only after the Critical/Major items below are resolved in DECISIONS.md/KNOWN_ISSUES.md. No code should be written against an ambiguous auth spec.

## Findings

| ID | Sev | Ref | Issue | Required change |
|----|-----|-----|-------|-----------------|
| QA1 | **Critical** | ARCH §6 L88 "cookie option" | Auth mode (httpOnly cookie vs bearer) unresolved, yet §6 already half-commits to cookies. CSRF strategy, token storage/rotation, CORS-with-credentials and refresh semantics cannot be designed against two modes; parallel implementers will diverge mid-phase. | ADR in DECISIONS.md before any backend auth code: pick one mode, document CSRF defence (SameSite+token for cookie; storage/XSS-exfil mitigation + rotation for bearer). Gate Phase 1 scaffolding on it. |
| QA2 | **Major** | ARCH §6 L91 | "TLP preserved end-to-end" is labelling, not enforcement: no user-clearance model and no named enforcement point. A reader can query/export TLP:RED content today. AGENTS.md §5 rule 5 is unenforceable as written. | Define enforcement at API filter + export/report boundary; require a test proving a CLEAR report provably contains no AMBER+STRICT/RED content before any export feature is accepted. |
| QA3 | **Major** | ARCH §6 L89 | Audit = "middleware for mutations" only. Misses auth events (login/logout/failure), denied-authorisation attempts, actor id on anonymous calls, and append-only/integrity requirements. | Specify audit schema (actor, action, target, before/after hash where cheap, ts, ip) and coverage incl. auth + denial events; state-change endpoints get hooks, not just middleware. |
| QA4 | **Major** | ARCH §6/§8 | Connector SSRF/hostile-data posture absent from architecture: no allow-list requirement, size/time/decompression caps, XML entity-expansion policy. §8 connector tests are recorded fixtures only — happy path. | Add connector hardening section to §6; require negative fixture proving non-allowlisted/private/metadata IPs refused, plus oversize/timeout/partial-failure consistency tests per connector. |
| QA5 | **Major** | ARCH §8 L101-106; STDS §6 | CI is a tool list, not gates: no required-checks definition, no secrets scan (gitleaks/trufflehog), no coverage floor, no mypy/typecheck gate, no TDD-order check. "Evidence tests ran" (§4/STDS §6) is unverifiable manual bookkeeping — weak work can reach DONE. | Define blocking CI: ruff+mypy+bandit+pip-audit+npm audit+secrets scan+coverage floor (≥80% services/authz)+authz matrix job, all required checks; TEST_RESULTS.md generated from CI run IDs, not hand-typed. |
| QA6 | **Major** | ARCH §8 | No test architecture for workers/jobs — the ingestion path that writes CTI data. Job idempotency (duplicate ingest), bounded retry/backoff+jitter, poison-message handling unaddressed; worker job model is still an open question (§9 L110). | TEST_STRATEGY.md must define worker cases before Phase 1: duplicate-ingest idempotency test, retry-bounds test, partial-failure leaves consistent state. Resolve queue-vs-scheduler in DECISIONS.md first. |
| QA7 | **Major** | ARCH §8; STDS §6 L52 | Authz denial tests exist only as per-task obligation ("in the task's test set"); no central role×endpoint matrix suite. Gaps accumulate invisibly across tasks. | Mandate a generated authz-matrix test (every route × every role, expected allow/deny) run in CI from Phase 1; unlisted routes fail the build. |
| QA8 | **Minor** | ARCH §8 L103-104 | No Alembic migration testing (upgrade/downgrade against seeded sample data); schema drift risk into Phase 2+. | Add migration up/down test to CI once first migration lands. |
| QA9 | **Minor** | ARCH §8 L104 | Canvas/SVG visualisations (ECharts, React Flow, MapLibre) are untestable in jsdom; Vitest/RTL will silently pass broken visuals. | Extract view-model/layout logic into pure units for Vitest; add Playwright screenshot/visual-regression smoke for the 2–3 key views per phase. |
| QA10 | **Minor** | ARCH §8 L106 | Semgrep deferred to Phase 7 is late for a sensitive-data platform (bandit covers Python only). | Pull Semgrep (or equivalent SAST) into CI at Phase 1; justify deferral in KNOWN_ISSUES.md if kept. |
| QA11 | **Minor** | ARCH §6 L88-89 | RBAC roles admin/analyst/reader are adequate for MVP, but no written role→capability matrix (e.g., who may *approve* an assessment per AGENTS.md §5 rule 2; audit visibility). | Publish the role matrix alongside the auth ADR; QA7 builds on it. |

## Required gates before Phase 1 starts

1. **G1** — Auth-mode + CSRF ADR resolved (QA1) and role/capability matrix published (QA11). No backend auth code before this.
2. **G2** — CI pipeline defined with the blocking checks in QA5, including secrets scan and coverage floor; DONE requires a green CI run ID recorded in TEST_RESULTS.md.
3. **G3** — TEST_STRATEGY.md lands *before* first Phase 1 `[feat]` commit and includes: authz matrix (QA7), worker idempotency/retry (QA6), connector SSRF-negative fixtures (QA4).
4. **G4** — TLP enforcement point + export-boundary test defined as standing acceptance criteria for any ingestion/export task (QA2).

Consolidate QA1–QA7 into DECISIONS.md/KNOWN_ISSUES.md per ARCHITECTURE §9 before Phase 1 kickoff. Verdict: **REJECT** until G1–G4 are in place; re-review is document-only and fast.
