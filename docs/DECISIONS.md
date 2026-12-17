# Architecture Decision Records

Format: title · status · context · decision · consequences. Newest first.

---

## ADR-028 — Production go-live target architecture (Phase 9)
**Status:** Accepted (2026-12-16) · source: user decisions 2026-12-16 (deployment topology, backup storage, monitoring posture, ingestion cadence)
**Context:** Phases 0–8 delivered a complete, gate-verified platform (local `make ci` + remote CI both green; KI register fully dispositioned). Go-live requires decisions on where it runs, how data is protected off-host, how failures are noticed, and whether ingestion is scheduled. User decisions: single-host Docker Compose behind a reverse proxy; S3-compatible object storage for off-host backups; NO external alert channel at launch (dashboard + manual checks); daily automated ingestion refresh.
**Decision:**
1. **Topology:** single-host Docker Compose behind **Caddy** (automatic Let's Encrypt TLS, minimal config; nginx acceptable if operator familiarity dominates — P9-02 implements the recommendation). Delivered as a **production overlay** (`docker-compose.prod.yml` pattern) so the base dev/test stack is unchanged by default. Only the proxy binds public ports (80/443); api/postgres/redis remain host-loopback/compose-internal (current posture preserved). `TRUSTED_PROXY_HOPS` set to exactly the proxy hops the operator owns (KI-007 mechanism — the forgeability caveat applies).
2. **RPO/RTO:** RPO ≤ 24h (daily dump interval, tunable via `BACKUP_INTERVAL_SECONDS`). RTO: rebuild on a fresh host from the off-host encrypted copy — ≤4h single-operator **estimate**, to be rehearsal-verified (measured, not assumed) in P9-08.
3. **Backups:** **restic** (encrypted, versioned) repository on S3-compatible object storage; scheduled off-host replication of the verified dumps (P8-08 capture+drill chain unchanged); **restore-from-S3 is the acceptance proof** — tested against MinIO in a profile-gated, digest-pinned test overlay (real S3 API, no production credentials needed for evidence); production S3 = endpoint/credentials config swap documented. Closes the KI-020 residual; folds the KI-021 one-liner (same script is touched). **Amended 2026-12-16 (P9-04 delivery, QA review 16 ratified the contract):** the test stand-in is **SeaweedFS**, not MinIO — MinIO became unobtainable (Docker Hub repo deleted 2026-09-11; quay.io anonymous pulls 401 from 2026-09-24; repo archived 2026-04-25 — independently verified via `docker manifest inspect`, exit 1). SeaweedFS 4.58 (digest-pinned, profile-gated, tmpfs-backed) is a real, actively-maintained S3-API target whose README lists restic as a supported client; the acceptance contract is unchanged (real S3-API target, restore-from-S3 proof, production S3 = config swap).
4. **Monitoring posture (honest scope):** no external alert channel at launch. Detection = `last-drill-status.json` marker + `ops-status.sh` one-command summary + RUNBOOK daily-check procedure. **Recorded revisit trigger:** multi-operator use, any production SLA, or a data-loss incident — at which point the hook output wires to a channel (email/webhook). This is a conscious residual, not an oversight.
5. **Ingestion:** daily automated refresh via arq cron (framework proven by P8-01): KEV+advisories daily, NVD/EPSS daily (existing backoff), ATT&CK weekly re-ingest of the **pinned** version — version bumps remain a manual ADR-level decision (ADR-015); MISP/TAXII config-gated, default off (instance-specific). Failures surface through the existing collection_run + RunsPage machinery.
6. **DB roles:** least privilege per service — `cti_api` (DML only: no DDL/TRUNCATE/DROP), `cti_worker` (no DROP), `cti_migrate` (owns alembic DDL); closes the KI-003 wontfix note. The drill's CREATEDB requirement is a documented trade-off (drills run under the owner role in a maintenance context).
7. **Secrets:** environment-only injection via host `.env` (0600, operator-owned); NO secrets manager for MVP — recorded as future hardening, not a launch blocker (gitleaks + committed-secrets scan gate the repo side).
**Deploy-time prerequisites (inputs, not code):** production domain + DNS (Let's Encrypt requires a domain; an IP-only launch needs a different TLS story — self-signed/internal CA or private-network access); S3 endpoint + credentials; host access.
**Consequences:** MVP scope boundary recorded honestly — out: Kubernetes, SSO/SAML, multi-host HA, metrics stack, formal pen-test (recommended as a separate engagement), load testing beyond smoke. Single host means host loss = downtime until rebuild (RTO above). Every Phase 9 task gates through the standard pipeline (TDD red→green, independent QA, PM acceptance per ADR-027).

---

## ADR-027 — Subagents re-enabled, dispatched one at a time (supersedes ADR-013 execution model)
**Status:** Accepted (2026-12-14) · source: user directive
**Context:** ADR-013 (2026-12-01) retired subagents after repeated concurrent LM Studio sessions overloaded the local model server, which could serve only one query at a time; all Phase 8 work so far has been inline with self-reviewed QA/PM gates. On 2026-12-14 the user directed: "Use all available sub-agents and skills and start implementing using TDD according to current plan" — reversing the no-subagents directive — and clarified that a request queue has since been introduced, so the one-query-at-a-time constraint is mitigated and concurrent dispatch is acceptable.
**Decision:** Role agents under `.opencode/agents/` may again be dispatched for implementation, QA/security review and PM acceptance; reviewer independence is restored (a reviewer must never review code its own session produced). The queue removes the hard one-at-a-time constraint. **Amended 2026-12-16 (user directive): keep concurrent LLM sessions minimal — context switching on the local model is expensive — so dispatch ONE subagent at a time by default (implement → QA → PM acceptance → next task) and batch the short QA/PM gate sessions per wave rather than per task; parallel dispatch only with explicit user approval or to let in-flight sessions finish without wasting their work.** One-tool-call-per-message still applies to the primary session. Skills are loaded into the primary session and applied directly. AGENTS.md §1 updated to match.
**Consequences:** Phase 8 remainder (P8-08, P8-09) and all later work run through the original pipeline (specialist → orchestrator integration → independent QA → PM acceptance) and are recorded as such — unlike P0–P8-07 which stay honestly labelled self-reviewed. Wall-clock per task may vary with dispatch pattern; model-server stability is now protected by the request queue. ADR-004 (sequential subagent execution) and ADR-008 (backoff policy) mechanics are again live; ADR-013's self-review requirement applies only to work already delivered under it.

---

## ADR-026 — Operational hardening: profile-gated backup sidecar; uvicorn logs through the JSON pipeline (P7-05)
**Status:** Accepted (2026-12-03)
**Context:** KI-020 (Major): dump capture was manual-trigger only. KI-001/002: uvicorn server logs (incl. ASGI tracebacks) bypassed the JSON formatter, and the worker's root-handler wiring double-emitted every arq line. Full-system verification found per-component habits had masked all three.
**Decision:** (a) Backup capture automated as an **opt-in compose profile** (`--profile backups`) running pg_dump inside the same pinned postgres image — immediate + periodic dumps, atomic tmp→mv staging, count-based retention to a named volume; default stack unchanged. Drill automation, alerting and off-host copies deliberately NOT shipped — documented residual (KI-020 downgraded Minor). (b) uvicorn started with `--log-config uvicorn_log_config.json` shipped in the image so all server logs use JsonLogFormatter; worker drops basicConfig and blocks propagation on the arq tree. All three contracts pinned by tests.
**Consequences:** RPO bounded to one dump interval when the profile runs, without forcing backup infra on every deployment; honest scope note that same-host dumps are not disaster recovery. Log output uniformly machine-parseable including tracebacks. Lesson recorded: `make ci` and clean-clone must run as full chains per phase — partial gate runs let drift accumulate silently.

## ADR-025 — Export formats share one block model; binary byte-determinism out of scope (P6-05)
**Status:** Accepted (2026-12-03)
**Context:** P6-04 shipped md/json export with a byte-stability contract. P6-05 adds docx/pdf and the acceptance says "same rendered content" — re-implementing section ordering, kind labels and reference formatting per format invites drift between formats, and naive byte-comparison determinism fails for binary containers (zip entry timestamps in docx; reportlab document IDs/dates in PDF) without contorting both libraries.
**Decision:** `export_blocks(report)` is the single content model — TLP banner value, title, ordered sections with kind labels, text and resolved references. All four renderers serialise these blocks; format code contains layout only. Determinism contract: md/json remain byte-identical (unchanged); docx/pdf are asserted structurally (parsed-back content equality across renders) because container metadata is not part of the analytical record.
**Consequences:** A renderer that drops or reorders content fails the block-model test, not a format-specific string diff. PDF text extraction in tests would need another dependency for marginal gain — magic bytes + shared blocks + full docx parse cover the contract; documented as such rather than silently skipped.

## ADR-024 — TLP export boundary enforced at three points with one comparator (P6-03)
**Status:** Accepted (2026-12-02)
**Context:** Reports cite evidence whose TLP marking can be higher than the report's own, and evidence can be reclassified after a report is drafted. A single check at write time cannot cover drift; checks scattered across render paths invite ad-hoc string compares of marking names.
**Decision:** One comparator — `app.core.tlp.rank` (TLP:2024 ordering) — defines the boundary everywhere. Three enforcement points: (1) create/update reject references to above-ceiling evidence with 422 naming each offender; (2) publish re-checks under row lock and refuses 409 when drift occurred after drafting — silent dropping at distribution time would hide the problem from the analyst who is accountable for what leaves the platform; (3) every read/render path filters above-ceiling references as defence-in-depth, per-report ceiling on list responses. Down-marking evidence restores eligibility without poisoning stored references.
**Consequences:** Export paths inherit filtering by reusing `get()` — choosing an output format cannot bypass the boundary. The dedicated suite sweeps all 16 marking pairs against an oracle independent of app code, so a future ad-hoc compare fails there rather than in production.

## ADR-023 — Report lifecycle: publish freezes; references resolve at read time (P6-01/P6-02)
**Status:** Accepted (2026-12-02)
**Context:** Reports are the intelligence-cycle output surface. Two integrity demands conflict with naive CRUD: what was distributed must not silently drift, and citations must stay truthful as cited entities evolve (actors get renamed, evidence gets reclassified).
**Decision:** Published reports are frozen — content edits require an explicit re-draft, and only the author or an admin may re-draft (a same-role peer must not be able to undo a colleague's publication). Section kind (fact/claim/assessment/hypothesis) is mandatory at the pydantic boundary. References store only {entity_type, entity_id} against a closed vocabulary; existence is validated in the write transaction (dangling → 422 naming offenders), while display labels are resolved read-time on every response path and never frozen into body JSONB. A vanished entity renders as "(deleted)" rather than silently dropping the citation from an already-distributed report's history.
**Consequences:** Storage stays small and drift-free; label staleness is structurally impossible. The cost is a per-read join, acceptable at report volumes. Re-draft authority adds one PermissionDeniedError path asserted in both API and service tiers.

## ADR-022 — Technique-mapping identity includes provenance (P5-02)
**Status:** Accepted (2026-12-02)
**Context:** P4-01 deduped mappings on (actor, technique, tactic). The two-channel matrix feed needs an analyst-asserted and a rule-derived mapping for the same actor/technique/tactic to coexist — otherwise a cell can never honestly show both channels, and the UI would have to pick one provenance to display.
**Decision:** Migration 0018 replaces the unique constraint with (actor_id, technique_id, tactic, inference_basis). Provenance is part of mapping identity: exact duplicates (same basis included) remain rejected — P4-01's duplicate→409 contract holds verbatim for identical request bodies. Downgrade refuses implicitly: Postgres rejects re-collapsing when provenance variants exist rather than silently merging them.
**Consequences:** Matrix cells carry `channels` as a set; counts reflect distinct provenances. Rule-derived noise cannot masquerade as analyst work because the basis is stored, not inferred from row order.

## ADR-021 — Threat scoring as a transparent dimension breakdown, never a composite number (P4-07)
**Status:** Accepted (2026-12-02)
**Context:** A single "threat score" invites false precision: it collapses capability, intent, opportunity and activity into one figure whose uncertainty is invisible, and it lets weight changes silently rewrite history. The threat-prioritisation standard for this platform requires dimensions to be scored separately with rationale.
**Decision:** `GET /actors/{id}/threat-score` returns per-dimension scores (0–100 or null) each carrying an explicit formula in its rationale string, plus the active weight set echoed and pinned as `weights_version`. No endpoint anywhere computes a composite. Dimensions with no modelled inputs return **null** with an explanation ("nothing on record", "no organisational target profile configured") — never a fabricated zero, which would read as evidence of absence. Weight sets are versioned and immutable; every assessment row is pinned to the set active at its creation (FK after backfill), so historical judgements stay interpretable after reconfiguration.
**Consequences:** Prioritisation UIs must render dimensions side by side; any ranking a consumer builds is its own explicit choice from published weights. target_relevance stays null until victimology inputs land — the API admits what it does not know instead of guessing.

## ADR-020 — Attribution expressed ONLY via attribution_statement (P4-06)
**Status:** Accepted (2026-12-02)
**Context:** Analytical rule 1 forbids auto-attribution from shared infrastructure, malware or techniques. Relationship edges and technique mappings can all *support* an attribution argument, but if any of them could be marked 'attributed' directly, the platform would silently encode attribution without hypotheses, alternatives or rationale.
**Decision:** `attribution_statement` is the single surface where the platform expresses attribution: a question, competing hypotheses (≥1), an ACH matrix whose ratings must reference declared hypotheses and real evidence rows, alternatives considered, and a level (candidate|reasonable|confident|high-confidence) that may only change through POST /{id}/level with a mandatory rationale captured verbatim in audit_log. Edges have no promotion verb — accepting an attributed-to-claim edge records that *someone else* asserted something; it never creates or mutates attribution state here. Statement fields are immutable after creation (PATCH → 405); only level moves.
**Consequences:** Attribution is always inspectable: hypotheses, matrix, discarded alternatives and every level-change rationale. The enum was named `statement_attribution_level` because `attribution_level` already exists since migration 0001 as the actor-status vocabulary (identified/assessed/suspected/unknown) — two distinct vocabularies coexist deliberately. A negative test asserts accepting a claim edge leaves attribution_statement row count unchanged.

## ADR-019 — Scan idempotency as a partial unique index, not app-side dedup bookkeeping (P4-04)
**Status:** Accepted (2026-12-02)
**Context:** Correlation scans re-run over the same memberships; duplicates would flood the review queue and concurrent scans could race past any check-then-insert in application code.
**Decision:** A partial unique index `uq_relationship_rule_pair` over (edge_type_id, src_type, src_id, dst_type, dst_id) WHERE created_by LIKE 'rule:%' makes one-open-edge-per-rule-pair a DB invariant; scans use INSERT … ON CONFLICT DO NOTHING against it. Analyst decisions are additionally remembered via suppression_signature (checked in both orientations for undirected types). Minted rows keep the rule's natural orientation (actor→campaign) — generators are deterministic, so dedup does not require canonical endpoint ordering.
**Consequences:** Scans are stateless and safe to run from any trigger (API now; arq worker later) without coordination. Decided pairs stay decided because the decided row itself still occupies the unique key. If a future rule emits actor↔actor undirected edges, its generator must emit one deterministic orientation.

## ADR-018 — Relationship tier ceilings: three independent caps (P4-03)
**Status:** Accepted (2026-12-02)
**Context:** Confidence tiers (confirmed/assessed/suspected) must be constrained so weak evidence classes can never masquerade as established facts, while analysts retain the ability to confirm genuinely corroborated links. ARCHITECTURE §4 mandates rule-tier ceilings and claim caps.
**Decision:** Three independent, explainable caps: (1) per-edge-type `tier_ceiling` in the versioned registry — max confidence that relationship kind can ever carry (claim types like attributed-to-claim are capped at 'suspected' by definition); (2) rule-minted edges (`created_by LIKE 'rule:%'`) capped at 'suspected' by a DB CHECK — invariant survives any application bug; (3) third-party claims (asserting_party set) capped at 'suspected' in the service. Manual 'confirmed' additionally requires ≥1 evidence reference (422 otherwise).
**Consequences:** Every refusal returns a specific message naming which cap fired, so analysts see *why* an edge was refused (rule 6). Registry seed uses ceiling='confirmed' for analyst-grade types — rules still cannot exceed suspected. Adding an edge type is a deliberate, versioned migration, not app config.

## ADR-015 — MITRE ATT&CK content pinned to release tag v20.0 (P3-02)
**Status:** Accepted (2026-12-02) · source: P3-02 connector design
**Context:** ATT&CK publishes new STIX bundles continuously under `latest`; an unpinned connector would make technique IDs, versions and mappings non-reproducible across runs and break test fixtures. Technique semantics can also change between releases (revocations, sub-technique splits).
**Decision:** Fetch only from the pinned tag URL `ATT&CK-v20.0` (enterprise-attack bundle). The connector records each object's STIX `version` and upserts version-guarded: re-ingest creates zero duplicates and updates changed versions only. Live smoke tests target the same pinned URL as fixtures. Upgrading the pin is an explicit repo change (bump constant + refresh fixtures), not a runtime behavior.
**Consequences:** Deterministic catalog state per release; technique-version awareness available to analysts via stored `version`. Cost: new ATT&CK releases require a deliberate upgrade task. Related dep note: P3-03 promoted `httpx` and `defusedxml` to runtime dependencies (connectors import them in production — defusedxml specifically so RSS parsing blocks XML entity attacks).

## ADR-016 — Connector idempotency via unique NULL `evidence.external_ref` (P3-05)
**Status:** Accepted (2026-12-02) · source: P3-05 MISP ingestion design
**Context:** Every connector must be re-runnable without duplicating intelligence records. Natural keys differ per feed (event UUID, CVE id, STIX id), and internal rows have no external key at all — a single generic mechanism was preferred over per-feed dedup tables.
**Decision:** `evidence.external_ref` TEXT with a partial unique index (NULLs excluded) holds the connector-scoped source key (`misp:<event_uuid>`, etc.). Ingestion uses INSERT … ON CONFLICT DO UPDATE, so re-runs update in place and record counts stay flat. Feeds without stable ids keep their own natural-key upserts (CVE id, STIX id) at the table level.
**Consequences:** One mechanism serves all evidence-producing connectors; provenance stays intact because source/collected_at are written per row. Residual: external_ref format is a naming convention (`<connector>:<key>`), not DB-enforced — connector code review keeps it consistent.

## ADR-017 — Entity resolution: candidate queue with analyst-approved, reversible merges (P3-06)
**Status:** Accepted (2026-12-02) · source: P3-06 design; analytical rule 1
**Context:** Duplicate actors accumulate across connectors and manual entry. Auto-merging from shared aliases/IDs alone violates the attribution-integrity rule (never auto-link actors from weak signals). Analysts need explainable suggestions, not silent data mutation.
**Decision:** Deterministic detection rules only — external-id match 0.95, name-vs-alias 0.85, shared alias 0.75 (case-insensitive) — producing `entity_candidate` rows whose JSONB evidence lists every rule hit; per-pair score = max. Scans are idempotent via a partial unique index on the actor pair while status='open', and decided pairs are never re-suggested. Approval merges the loser into the older-created winner: loser is archived (`is_active=false`), never deleted; aliases/external-ids move by row id with a full snapshot (including conflict-skipped rows) enabling revert, which flips ids back and un-archives. One merge per candidate. RBAC: analyst+admin read candidates; scan/approve/deny/revert admin-only.
**Consequences:** Zero auto-attribution risk; every link is inspectable and reversible; audit trail records who merged what and why. Cost: merge/revert logic must maintain snapshot completeness — covered by service-tier tests (conflict-skips, post-merge collisions, error branches).

## ADR-014 — CI stage topology, tier split and coverage-baseline mechanism (P1-07)
**Status:** Accepted (2026-12-02)
**Context:** P1-07 requires ordered blocking gates on a local-model project where `make ci` must reproduce every gate. Tests had no unit/integration boundary; pip-audit cannot re-resolve the ADR-012 redis override; gitleaks filesystem-scan mode flags gitignored dev `.env`.
**Decision:** (a) pytest marker `integration` splits tiers empirically (58 unit / 70 integration); CI runs `-m "not integration"` then `-m integration` against ephemeral Postgres/Redis service containers pinned to the compose image digests. (b) Stage order lint→typecheck→unit→worker-smoke→alembic-fresh→integration→authz-matrix→security→coverage-gate, chained via `needs:` and mirrored 1:1 in Makefile targets — Makefile is the single source of truth for commands. (c) Coverage floors enforced by `backend/scripts/check_coverage.py` (statement-weighted group aggregation); main pushes emit a baseline artifact (`--emit-baseline`) that PR runs download for strict regression checks; no baseline ⇒ floors only, logged. (d) pip-audit added as dev dep and audits the locked venv directly (`--skip-editable`, no re-resolution). (e) gitleaks runs git-aware over full history with a path allowlist limited to `.env.example` placeholders.
**Consequences:** CI semantics reproducible offline via `make ci`; tier split must be maintained by convention when adding tests (marker omission defaults to unit — authz-matrix + coverage gate catch most drift); baseline flow unproven until first GitHub run (no remote yet) — tracked as KI-012/KI-013.

## ADR-012 — arq 0.28 with redis-py 8.2 via uv override-dependency
**Status:** Accepted (2026-11-30) · source: P1-02 worker image build
**Context:** Queue choice is arq [ADR-010], but arq 0.28.0 declares `redis[hiredis]<6` while the backend pins `redis==8.2.0` (P1-01). Downgrading redis would regress a dependency another agent pinned and tested; uv cannot resolve both constraints as declared.
**Decision:** Add `arq==0.28.0` and force `redis==8.2.0` project-wide via `[tool.uv] override-dependencies`. Justified empirically: every symbol arq imports (`redis.asyncio.Redis/ConnectionPool/Retry/Sentinel`, `RedisError`, `ResponseError`) exists unchanged in redis 8.2, and an enqueue→execute→result round-trip against real Redis 7 passed on Python 3.13 (also re-proven end-to-end by `scripts/compose-smoke.sh` against the running worker).
**Consequences:** One venv serves api+worker; no redis downgrade churn. Residual risk: arq is maintenance-mode and untested upstream against redis-py 8 — pip-audit/CI smoke (P1-07) watch for breakage; revisit queue choice if a future redis major removes an imported symbol.

---

## ADR-013 — Inline single-threaded execution; subagents retired
**Status:** Accepted (2026-12-01) · source: user directive
**Context:** Repeated concurrent LM Studio sessions despite delegation discipline (child + parent activity, background title/compaction requests on the same local server). User directive: no subagents, no parallel tasks; single-threaded work with skills loaded inline.
**Decision:** All implementation, QA/security review and PM acceptance are performed inline in the primary session. One tool call per message. Formerly independent gates become documented self-review passes (honest labeling required). Agent definitions remain as role documentation only. Failure handling unchanged: +15-min automation timer, reduced-context continuation.
**Consequences:** Loss of reviewer independence — mitigated by explicit self-review checklists against acceptance criteria and re-running all evidence commands; slower wall-clock but stable model server. ADR-004/ADR-008 delegation mechanics superseded for execution (backoff policy retained).

---

## ADR-011 — Graph query budget and truncation contract
**Status:** Accepted (2026-11-30) · source: R2-C4, R4
**Context:** Uncapped recursive CTEs + DOM graph rendering risk silently truncated graphs; analysts would read missing edges as absent relationships.
**Decision:** Default traversal depth 2, hard max 4; Postgres `CYCLE` guard; statement timeout; responses carry `truncated`, `limit`, per-node `degree_total`/`degree_returned`; UI must surface "showing N of M" + expand affordance.
**Consequences:** Slightly more complex graph API contract; eliminates a class of analytical-integrity failure.

## ADR-010 — arq job queue; Python pinned 3.13
**Status:** Accepted (2026-11-30) · source: R3, ARCHITECTURE §9
**Context:** Job handles promised without queue choice; Python 3.15 has wheel gaps for our stack (zstandard/lz4 missing, orjson glibc constraints).
**Decision:** arq on Redis for collection/correlation/export jobs (async-native with FastAPI/SQLAlchemy-async); backend pinned to CPython 3.13 in Docker image and pyproject; CI may add newer versions later as non-blocking matrix.
**Consequences:** One queue library, testable via Redis test double at unit tier + real Redis in CI; avoids bleeding-edge wheel breakage mid-project.

## ADR-009 — Auth mode: httpOnly cookie sessions for browser, scoped bearer tokens for API clients
**Status:** Accepted (2026-11-30) · source: R6-QA1, R3-Critical
**Context:** v0.1 left "httpOnly cookie option" ambiguous; dual-mode blocks CSRF/CORS/token-storage design.
**Decision:** Browser SPA uses httpOnly SameSite=Strict cookies (access 15 min + refresh rotation with reuse detection); state-changing requests require custom header (CSRF mitigation). Programmatic access uses separate long-lived scoped bearer tokens, distinct issuance path. No mixed mode per client type.
**Consequences:** One auth story per client class; CSRF strategy explicit; API-token revocation must be built into Phase 1 admin surface.

---

## ADR-008 — Strict single-session discipline with 15-minute failure backoff
**Status:** Accepted (2026-11-29)
**Context:** Threat Modeller review (P0-08) failed: LM Studio returned HTTP 500 "Context size has been exceeded" while the orchestrator session was also generating. User directive: one LLM session at a time; on failure wait 15 minutes before retrying.
**Decision:** (a) Orchestrator ends its turn immediately after launching any subagent — zero tool calls/generation until the idle report lands. (b) On LLM failure, schedule retry via automation timer (+15 min), then retry with reduced context: reviewer briefs must name exact sections to read (not whole files where avoidable), drop cross-review reading in favour of independence-by-separation, and cap written output (~80 lines). (c) Strict silence while a child runs — zero tool calls of any kind, including polls and placeholder questions. (d) When the failure timer fires, continue autonomously without asking permission.
**Consequences:** Wall-clock slows on failures; review depth slightly reduced — acceptable versus total session failure. P0-08 retried under this policy.

---

## ADR-007 — Bounded steps and scoped permissions for reviewer agents
**Status:** Accepted (2026-11-29)
**Context:** Small local model can loop on tool calls; reviewers must not damage the tree.
**Decision:** Review/analysis agents get `edit: deny` outside docs, `subagent: deny`, and a
`steps` cap. Engineer agents keep full workspace access but cannot spawn subagents.
**Consequences:** Safer sequential runs; orchestrator compensates for caps by splitting work smaller.

## ADR-006 — No model overrides in agent definitions
**Status:** Accepted (2026-11-29)
**Context:** All agents must run on the session's LM Studio Qwen3 Next Flash model; invented
model IDs break local runs.
**Decision:** Omit `model:` from every agent file so subagents inherit the parent session model.
**Consequences:** Single source of truth for model selection is the user's session choice.

## ADR-005 — TDD with mandatory Product Manager acceptance gate
**Status:** Accepted (2026-11-29)
**Context:** User directive: development shall be test-driven; all work checked by a product
manager subagent.
**Decision:** Red→green→refactor commit order enforced per task; new `product-manager` agent owns
acceptance criteria and is the only role that may mark tasks DONE. PM reviews every deliverable;
if session volume proves unreliable, review batches by feature cluster (100% coverage retained) — recorded here as a deviation.
**Consequences:** Higher session count per task; mitigated with minimal PM briefs (criteria + diff summary + test output).

## ADR-004 — Strictly sequential subagent execution
**Status:** Accepted (2026-11-29)
**Context:** Local LM Studio model fails with concurrent agent sessions.
**Decision:** One subagent at a time, always; orchestrator integrates and verifies between runs.
**Consequences:** Slower wall-clock delivery; orchestrator performs integration/docs work directly to conserve subagent sessions.

## ADR-003 — PostgreSQL-only persistence for MVP (no graph DB)
**Status:** Accepted (2026-11-29), revisit in Phase 5 if measured need
**Context:** Spec allows deferring dedicated graph infrastructure until justified.
**Decision:** Postgres 16 with JSONB metadata, FTS for search, typed relationship table + recursive CTEs for graph traversal up to bounded depth. Redis only as job queue/cache.
**Consequences:** One datastore keeps ops and tests simple; deep-path analytics may need materialised paths later.

## ADR-002 — Baseline stack: React/Vite/FastAPI/Postgres/Redis/Docker Compose
**Status:** Accepted (2026-11-29)
**Context:** Greenfield repo; spec §11 baseline applies since no existing architecture to preserve.
**Decision:** Adopt the spec baseline as-is (TanStack Query, Zustand, ECharts, React Flow, MapLibre; FastAPI/Pydantic/SQLAlchemy/Alembic).
**Consequences:** Well-known ecosystem, good AI-assist affinity; Python 3.15 system interpreter risk mitigated by pinning + Docker fallback (see PROJECT_ASSESSMENT §6).

## ADR-001 — Project location and scoping of OpenCode config
**Status:** Accepted (2026-11-29)
**Context:** Workspace is a container of unrelated projects; user confirmed `threatactors/` as target.
**Decision:** Standalone git repo at `/Users/carl/Documents/workspace/threatactors`; all agents/skills project-scoped under its `.opencode/`; global OpenCode config untouched.
**Consequences:** Clean isolation; agents only discoverable when working in this directory (intended).
