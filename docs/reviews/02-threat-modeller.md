# Review 02 — Threat Modelling Specialist (P0-08)

Scope: ARCHITECTURE.md §4–5, ROADMAP.md Phases 3–6 only. ATT&CK baseline verified against attack.mitre.org: **v20** (released 2026-10-13) is current — pin ingestion to a named version, never "latest".

## Judgements
1. **ATT&CK mapping support — PARTIAL PASS (confidence: high).** `observed|inferred` + confidence + evidence refs + attack-spec version in §4 and Phase 4 acceptance satisfy the core integrity rules. Missing sub-technique/tactic/matrix granularity, deprecation handling and inference *provenance* → mappings would not survive a v20→v21 release or an attribution challenge.
2. **Diamond Model / Kill Chain — FAIL on queryability (confidence: high).** Both appear as entity names only (§4 line 72). No role-typed vertex links, no meta-characteristics, no activity-thread linkage → storable but not analysable; the four investigation directions cannot be computed or rendered.
3. **Typed edges / explainable correlation — PARTIAL PASS (confidence: medium-high).** Tier + `created_by` + reasoning text is a genuinely good explainability base and Phase 4's negative auto-attribution tests are excellent. Missing edge-type ontology, review state and independent-source grouping → "explainable" is asserted, not enforced; no analyst review queue exists in the model at all.
4. **Graph visualisation — FAIL as specified (confidence: high).** React Flow + unbounded recursive CTE with no node budget, cycle guard, truncation flag or path return yields silently-misleading graphs on real ingested data and is a plausible self-inflicted DoS vector.

## Deficiencies
### Critical
- **C1** ARCHITECTURE §4 (Relationship) — confidence tier has no write-authority constraint: system rules can mint `confirmed`. Enforce by schema/check-constraint that rule-created edges are capped at `suspected`; only analyst-authored rows may raise a tier. Otherwise Phase 4 negative tests pass while the model still permits auto-attribution.
- **C2** §4 (Relationship) — no review state (`pending|accepted|rejected`), reviewer, reviewed_at or dismissal record → there is no analyst review queue in the data model; dismissed false edges will be re-minted by rules on every run. Add triage fields + persistent suppression keyed to (rule id, source, target).
- **C3** §4 (Relationship) — edge `type` is unconstrained free text. Publish a versioned edge-type registry: type, directionality, allowed source/target entity pairs, transitivity policy (default non-transitive), tier ceiling for rule creation. Free-text types make correlation unqueryable and unauditable.
- **C4** ROADMAP Phase 5 / §5 — recursive CTE has no depth cap, node budget, cycle guard or truncation signal. Silent truncation is an analytical-integrity failure: analysts conclude "no relationship exists" from a cut-off traversal. Mandate default depth 2 / hard max 4, `CYCLE` protection (PG14+), statement timeout, and a surfaced `truncated_at_depth` flag.
- **C5** §4 + Phase 3 — third-party STIX/MISP relationships would be ingested as edges with no source-trust weighting: an adversary can poison the graph by publishing attribution claims or co-locating infrastructure with a real actor. Require claim-level provenance (asserting party, upstream canonical source) plus C1's tier ceiling; vendor assertions are *claims*, not our observations.

### Major
- **M1** §4 TechniqueMapping — no sub-technique (`T1021/004`) granularity or parent/child rollup rule; mapping to a parent must NOT imply children.
- **M2** §4 TechniqueMapping — no `tactic` and no `matrix` (enterprise|mobile|ics). Techniques serve multiple tactics, so the Phase 5 heatmap is unattributable without tactic; IDs collide across matrices.
- **M3** §4 TechniqueMapping — version pin stores a number only. Snapshot technique *name* at mapping time and add a deprecation/replacement workflow: retired or renamed techniques must be flagged stale, never silently re-pointed.
- **M4** §4 TechniqueMapping — `observed|inferred` lacks inference basis (`analyst | source-asserted | rule-derived`) and author; a vendor's "observed" is their observation, not ours. Also missing first_seen/last_seen and incident-level mappings (actor/campaign only) → no technique co-occurrence or temporal clustering possible.
- **M5** §4 DiamondInstance — needs role-typed vertex links to existing entities (`role adversary|capability|infrastructure|victim`, many-per-role), meta-characteristics `confidence, complexity, multi-stage, extension` as queryable columns, and activity-thread linkage (thread id / previous instance) with phase-transition assessment. Without these it is a four-box diagram.
- **M6** §4 KillChainStageObservation — no enumerated 7 stages and no way to distinguish "stage not observed" from "not assessed". Add `observation_state(observed|absent|unassessable)` + observability note (Weaponization/Resource Development are typically invisible to defenders) + defensive-intervention field; stage timestamps need uncertainty bounds.
- **M7** ROADMAP Phase 4 — no query surface specified for Diamond/Kill Chain. Require axis-slice queries ("all instances where infra X is the infrastructure vertex") backed by indexed role lookups, else this is write-only storage.
- **M8** §4 Relationship — no validity window (`valid_from/valid_until`) or re-evaluation trigger; infra-reuse claims decay yet stale edges keep full weight. No contradiction handling: conflicting tiers from two sources persist as two unexplained edges despite "nothing silently overwritten".
- **M9** §4 Evidence — polymorphic links lack upstream-source grouping, so N evidence rows tracing to one vendor report read as independent corroboration. Add canonical/upstream source id; require ≥2 distinct upstreams before any tier above `suspected`.
- **M10** Phase 5 — React Flow is DOM-rendered and degrades past ~500–1000 nodes; CTI infrastructure fan-out exceeds that immediately. Mandate server-side subgraph selection, hard render cap (~300), degree-based hub aggregation (CDNs/shared hosting dominate layouts) and a documented canvas/WebGL fallback.
- **M11** Phase 5 — graph returns edges without connecting paths, so multi-hop chains get read as direct links. Return the path, render intermediate hops distinctly, never collapse a suspected chain into one implied edge.
- **M12** Phase 5 — confidence-tier filtering removes supporting edges, producing false "no relationship" conclusions; time-filter semantics (any vs all evidence timestamps) undefined → fabricated contemporaneity. Dim rather than remove; define window semantics explicitly.

### Minor
- **m1** §4 — no negative/absence edges ("assessed unrelated, rationale X"); analysts re-investigate dismissed leads indefinitely.
- **m2** §5 — layout determinism unspecified: require content-keyed dagre/elkjs plus per-analyst saved layouts or spatial memory breaks between sessions.
- **m3** §5 matrix heatmap — must render observed and inferred separately; merged coverage reads as confirmed capability.
- **m4** Phase 5/6 — graph export and report generation have no stated TLP-honouring step (AGENTS.md §5.5); a shared graph image can leak RESTRICTED nodes.
- **m5** Phase 3 — the ATT&CK STIX connector should record bundle version per CollectionRun so mapping pins are reproducible; not stated.

## Required changes (ordered)
1. §4: add edge-type registry, rule tier-ceiling constraint and review-state/suppression fields (C1–C3); add validity window, contradiction link and Evidence upstream-source grouping (M8–M9).
2. Specify DiamondInstance role links + meta-characteristics + activity threads, and KillChainStageObservation stage enum + `observation_state` (M5–M7); add axis-slice queries to Phase 4 acceptance criteria.
3. Extend TechniqueMapping: sub-technique, tactic, matrix, name snapshot, inference basis/author, first/last seen, incident-level rows, deprecation workflow (M1–M4). Add "mappings remain valid and flagged after an ATT&CK version bump" to Phase 4 acceptance.
4. Rewrite the Phase 5 graph bullet: depth cap + cycle guard + timeout + truncation flag, node budget & hub aggregation, path return, dim-not-remove filtering, TLP-aware export (C4–C5, M10–M12, m3–m4). Add acceptance: "graph declares its own truncation, and every rendered edge exposes type/tier/reasoning/evidence in one click".
5. Phase 4 negative tests: a rule cannot create `confirmed`; single-upstream evidence cannot exceed `suspected`; a dismissed edge is not re-created on the next run; shared infrastructure alone yields no actor link.

Falsification note: C1–C3 and M9 are structural claims — they are refuted only if a schema constraint or registry exists elsewhere in §4/§6 that this scope did not include. Judgements 2 and 4 rest on absence of specification, which is the finding itself.
