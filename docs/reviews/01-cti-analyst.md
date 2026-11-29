# Review 01 — CTI Analyst: Analytical Requirements (Phase 0)

Task: P0-07 · Reviewer: cti-analyst · Date: 2026-11-29
Scope reviewed: `AGENTS.md` §5; `docs/ARCHITECTURE.md` (§4 data model, plus §3/§5–§8 where they bear on analysis); `docs/ROADMAP.md` Phases 2–6. Cross-checked against project skills: threat-actor-analysis, intelligence-assessment, attribution-analysis, campaign-correlation, threat-prioritisation.
Findings graded **Critical / Major / Minor** per `DEVELOPMENT_STANDARDS.md` §6. Critical & Major must be consolidated before ROADMAP is marked Accepted (P0-13).

---

## 1. Judgements (with confidence)

**J1 — The planned evidence/provenance plumbing is sound; the attribution and finished-intelligence layers are not.**
*Confidence: highly likely.*
Evidence-linked assessments with immutable history, `observed|inferred` technique flags, version-pinned ATT&CK mappings, TLP end-to-end, non-anonymous correlations ("Correlations are never anonymous", ARCHITECTURE §4) are genuinely good design decisions and rare at draft stage. But as specified the platform has no first-class object for an attribution statement, no source reliability grading, and no independence tracking — so it can record *what is known* but cannot support *who did it* claims or disseminated finished intelligence without leaving the discipline entirely to free text outside the model. Basis: ARCHITECTURE §4 (Evidence/Assessment/Relationship definitions), ROADMAP Phases 2–6; absence of any attribution-statement, reliability-grade or independence construct in either document.

**J2 — Phase 3 entity resolution as written is an auto-attribution mechanism and violates AGENTS.md §5 rule 1 by construction.**
*Confidence: highly likely.*
ROADMAP Phase 3 specifies "normalisation → entity resolution → dedup with provenance" with no analyst gate, no merge queue, no reversibility. If MITRE's name for an actor and a MISP `original_source` alias resolve to the same `ThreatActor` row, the system has *asserted named-actor equivalence* — that is an attribution judgement made by code from shared names/aliases (a weak signal). Nothing in §4 or Phase 3 prevents this. What would falsify: a spec statement (not yet present anywhere) that actor merges are analyst-approved, evidence-backed and reversible.

**J3 — Confidence semantics will fragment into four incompatible ad-hoc scales unless a controlled vocabulary is defined in Phase 2.**
*Confidence: highly likely.*
Drafted so far: Relationship tiers `confirmed|assessed|suspected` (ARCHITECTURE §4); motivations `confirmed|assessed|unknown` (ROADMAP Phase 2); TechniqueMapping "confidence" with undefined scale (§4); Assessment confidence, undefined. The attribution skill's ladder is `identified|assessed|suspected|unknown`; the IC scale for assessment judgements is almost-certain→highly-unlikely. These are different things and two of them are missing tiers (`identified`, `unknown`). Frontend §5 promises "confidence rendered consistently via shared components" — impossible without one model-level source of truth per context.

**J4 — Target-relevance scoring as planned is unimplementable; the protected scope it must measure against does not exist in any entity.**
*Confidence: highly likely.*
Threat-prioritisation defines target relevance as "overlap between actor's known victimology and **protected scope (sectors/countries/orgs configured)**". Neither ARCHITECTURE §4 nor ROADMAP Phases 2–6 contains a protected-scope/PIR entity, sector taxonomy, or any consumer-profile configuration. Phase 4 promises "assessment scoring with configurable weights" — but one of the five dimensions has nothing to score against, so it will be filled by vibes and still feed the composite.

**J5 — Phases 4–6 acceptance criteria are testable but analytically thin; several planned features will pass their tests yet produce indefensible output.**
*Confidence: moderately likely.*
Phase 4's "no auto-attribution from weak signals (negative tests prove this)" and "every relationship inspectable to evidence" are excellent, concrete gates. But the ACH workspace, confidence model, Diamond/Kill-Chain features, Phase 5 heatmap/map and Phase 6 report generation have no acceptance criteria touching *analytical* correctness (matrix completeness, contradiction surfacing, composite-with-components rendering, assumptions/gaps sections). Features can go DONE with green Playwright smokes while being analytically hollow.

---

## 2. Deficiencies by file/section

### Critical

**C1 — Entity resolution / dedup without analyst gate.** `docs/ROADMAP.md` Phase 3; `ARCHITECTURE.md` §4 (ThreatActor, aliases), §3 (`correlation/` "entity resolution").
Silent actor/campaign merges = machine attribution from alias/name overlap. Violates AGENTS.md §5.1 and campaign-correlation merge discipline ("nothing auto-merges actors or campaigns silently"; superseded links keep pointers + reason). Also: aliases carry no provenance (source of each alias), so resolution rules cannot even weight a Tier-D vendor alias against a victim-side forensic name.

**C2 — No source reliability grading and no independence lineage.** `ARCHITECTURE.md` §4 Evidence ("source record ref, quote/description, URL, TLP marking, collected_at"); §4 CollectionRun.
Attribution preconditions require ≥2 evidence lines from *genuinely independent collection paths (shared upstream feeds are not independent)*; ACH requires each evidence item "with source + reliability grade"; the attribution skill's Tier A–D ladder must be recorded per item. None of this exists in the model. Consequence: single-source high-confidence attribution becomes possible, and MISP events that merely re-publish a vendor report will count as corroboration. Connector note: `misp.py`/`taxii.py` normalisation must preserve upstream origin (`original_source`, feed UUID) — currently unspecified in §3's connector contract.

**C3 — Attribution is not a first-class object; Relationship confidence conflates link strength with "who did it".** `ARCHITECTURE.md` §4 Relationship ("typed edge … confidence tier confirmed|assessed|suspected"); ROADMAP Phase 4.
An actor↔campaign edge labelled `confirmed` reads as attribution, but the model has nowhere to record: the attribution question, competing hypotheses (ACH reference), evidence tiers/independence groups, alternatives considered, what would change the assessment, or the attribution confidence level (`identified|assessed|suspected|unknown`). The tier set is also missing `identified` and `unknown`. Finished intelligence per the attribution skill's output format cannot be persisted at all.

**C4 — No review state machine for system-generated links/merges; no supersession on Relationship.** `ARCHITECTURE.md` §4 (Relationship has `created_by`, reasoning text, but no status/superseded-by); ROADMAP Phase 4 ("explainable correlation rules").
"Correlations are never anonymous" is necessary but not sufficient: a rule-created edge with evidence links still presents as an accepted fact in the graph. campaign-correlation requires auto-suggested links to enter an **analyst queue** (proposed → approved/rejected, review status carried on the link) and superseded links to keep pointer + reason. §4's provenance rule ("Nothing is silently overwritten") covers rows but no mechanism for *edges* is specified — what happens when a rule re-fires with different output?

### Major

**M1 — Classification and motivations are bare actor attributes, not assessment-grade assertions.** `ARCHITECTURE.md` §4 ThreatActor; ROADMAP Phase 2.
AGENTS.md §5.2 requires *every* assessment to carry score/rationale/evidence/confidence/date/author/review date. threat-actor-analysis requires classification basis (behavioural/sourced, never geographic/political assumption) with confidence, and motivations each tagged confirmed|assessed|unknown **with evidence refs and ranking**. As drafted, `classification` is an editable enum with no history — a nation-state label could be applied in one click with zero evidence trail. Motivations have confirmation state but no specified evidence linkage or rank field.

**M2 — No observation-time on Evidence/observations; only `collected_at`.** `ARCHITECTURE.md` §4 Evidence, CollectionRun.
Temporal correlation (campaign-correlation), Activity scoring ("last 90d vs historical baseline"), the Phase 5 timeline and Kill-Chain staging all need *when the activity was observed*, distinct from ingestion time. A bulk backfill of 2019 STIX data would make actors look maximally active. Add `observed_at` (and optional first/last-seen window) to evidence/observations; define which timestamp each feature uses.

**M3 — No protected-scope / PIR entity.** See J4. Needed before Phase 4 scoring: a consumer profile (sectors, countries, org types, tech platforms + taxonomy name), referenced by target-relevance rationale. Also gives the platform its "priority intelligence requirements" anchor per AGENTS.md's stated purpose.

**M4 — Confidence vocabulary fragmentation and risk of numeric false precision.** See J3. Additionally Phase 4's "confidence model" is one phrase: if it computes a number from signals, it will blend source reliability with judgement confidence (forbidden by intelligence-assessment) and produce fake-precision scores. Required: controlled vocabularies per context (IC language for assessment judgements; attribution ladder for who-did-it edges; `observed|inferred` for behaviour), stored as enums, rendered from one shared component map.

**M5 — Assessment history lacks revision lineage, assessor type, override reason and staleness enforcement.** `ARCHITECTURE.md` §4 Assessment ("new row per revision"); ROADMAP Phases 2, 4.
Missing: link to superseded revision; mandatory change/override reason; `assessor = user | system-rule-id` labelling (threat-prioritisation rule 3); weight-set version stored with each composite so historical scores remain reproducible when weights are reconfigured ("configurable weights", Phase 4 — a composite without its weight set is uninterpretable history); enforcement that assessments past `review_due` render as stale, not current (explicit anti-pattern).

**M6 — Contradictions between sources have no representation.** Absent from §4 entirely.
intelligence-assessment: "Contradictory sources are recorded as contradictions — do not average them away." Two vendors disagreeing on campaign scope or actor naming must be linkable as a contradiction and surfaced in the graph, ACH matrix ("residual contradictions") and reports. Today an analyst's only option is two parallel edges and hope nobody sums them.

**M7 — Phase 5 visualisations encode known indefensibility traps.** `docs/ROADMAP.md` Phase 5; ARCHITECTURE §5.
(a) ATT&CK matrix heatmap: technique-count heatmaps rank by breadth — the explicit threat-prioritisation anti-pattern ("breadth ≠ threat"). Must render as *observed-behaviour coverage* with observed/inferred distinction, never as a threat score. (b) MapLibre "targeting map": victim-country choropleths visually imply actor origin/geography; must be labelled reported-victimology with per-feature source refs, and must not join to classification. Add these as acceptance criteria, not just design taste.

**M8 — Campaign vs IntrusionSet vs Incident semantics undefined; no controlled relationship-type registry.** `ARCHITECTURE.md` §4 (three entities listed in one line); ROADMAP Phase 4 ("campaigns CRUD + linking").
Without containment rules (what belongs to a campaign, how MITRE intrusion sets map to campaigns) and a typed edge vocabulary (`targets`, `uses-malware`, `shares-infrastructure-with`, `attributed-to`…), correlation output is incoherent and the negative tests of Phase 4 can't be written — you cannot test that "shares-infrastructure-with never yields attributed-to" if both are free-text edges.

**M9 — Evidence items carry no epistemic status.** `ARCHITECTURE.md` §4 Evidence; ROADMAP Phase 6 ("fact/claim/assessment/hypothesis labelling").
Phase 6 promises correct fact/source-claim/assessment/hypothesis labels in reports, but the data model doesn't store that distinction on evidence or assessments — so report generation cannot auto-label and will guess. Add `kind: fact | source_claim | analyst_observation | inference` (or equivalent) to Evidence; TechniqueMapping already models this pattern (`observed|inferred`) — extend it consistently.

### Minor

**m10 — ACHAnalysis underspecified.** §4 lists the entity; Phase 4 "ACH workspace". intelligence-assessment requires the *full matrix* persisted (hypothesis × evidence, Consistent/Inconsistent/NR, scored on inconsistency, diagnostic-evidence weighting, reasoning trail). If it lands as a hypotheses+conclusion blob, §5.6 ("inspect why") fails for attribution questions. Specify columns or an ADR.

**m11 — Diamond/Kill-Chain entities risk being decorative.** `DiamondInstance`, `KillChainStageObservation` (§4) must be evidence-linked and incident-scoped; campaign-correlation requires missing middle stages to flag collection gaps. One line each in Phase 4 is not a spec.

**m12 — Correlation rule versioning.** Rules change; links created months ago should record the *rule version* that produced them (same discipline as ATT&CK version pinning, which §4 gets right).

**m13 — Report assembly must compute most-restrictive TLP from constituent evidence and gate redistribution of TLP:RED/AMBER items.** ARCHITECTURE §6 preserves markings end-to-end; Phase 6 export needs the inheritance rule stated explicitly.

**m14 — Polymorphic Evidence link table loses FK integrity.** Acceptable MVP tradeoff (Postgres-only, ADR-003) but should be an explicit ADR with a validation-service requirement, not silent.

**m15 — SAT coverage is ACH-only.** Key Assumptions Check (required before disseminating high-confidence judgements), Indicators & Warnings, red team/devil's advocacy have no home in §4 or Phases 2–6. Either add lightweight support or record deliberate deferral in DECISIONS.md so it isn't "forgotten scope".

---

## 3. Required changes for roadmap / data model

Concrete, actionable for P0-13 consolidation:

**Data model (ARCHITECTURE §4):**
1. **Source entity with `reliability_grade` and upstream lineage** (`original_source`, feed/channel UUID) so independence groups can be computed; connector contract (§3) must preserve them. *(fixes C2)*
2. **AttributionStatement object**: question, actor/campaign refs, ACHAnalysis ref, evidence items (tier + reliability + independence group), attribution confidence enum `identified|assessed|suspected|unknown`, alternatives-considered text, "what would change this", assessor, dates. Relationship keeps link-confidence but gains a controlled type registry; `attributed-to` edges reference an AttributionStatement rather than carrying attribution meaning implicitly. *(fixes C3)*
3. **Relationship status machine**: `proposed | analyst_approved | rejected | superseded(+pointer+reason)`; queue view in Phase 4 acceptance criteria. *(fixes C4)*
4. **Evidence additions**: `observed_at` (+first/last-seen window), `kind` (fact|source_claim|analyst_observation|inference), reliability grade via Source, contradiction link type between evidence/items. *(fixes M2, M6, M9)*
5. **Assessment additions**: `supersedes_id`, mandatory change reason, `assessor: user | system_rule`, weight-set version on composites, staleness derived from `review_due`. *(fixes M5)*
6. **Classification & motivations as assessment-backed assertions** (or carry the full §5.2 metadata set + history). Alias rows get provenance (source record ref) and confidence. *(fixes C1 partially, M1)*
7. **ProtectedScope/PIR entity**: sectors/countries/org types/platforms with a named taxonomy; referenced by target-relevance rationale. *(fixes M3/J4)*
8. **Controlled vocabularies as enums** for: IC confidence language (assessments), attribution ladder (attribution statements), relationship types, evidence kinds — one shared definition consumed by API + frontend components. *(fixes J3/M4)*

**Roadmap:**
- **Phase 2**: add acceptance criteria — classification/motivation edits require evidence link + history; alias provenance mandatory; confidence enums frozen and tested (invalid enum rejected at API boundary).
- **Phase 3**: entity resolution outputs *merge suggestions to an analyst queue*; no automatic actor/campaign merge ever ships; merges reversible with recorded reason; independence lineage captured per source. Add negative test: two actors sharing a name string do not auto-merge.
- **Phase 4**: specify ACH matrix persistence (full matrix, inconsistency scoring); enumerate "weak signals" for the negative tests exactly as attribution skill does — shared IP/domain/cert alone ⇒ max `suspected`; shared malware/tooling alone ⇒ `suspected`; shared ATT&CK techniques ⇒ zero attribution value; correlation rule versioning; Diamond/Kill-Chain evidence-linkage criteria.
- **Phase 5**: acceptance criteria for heatmap labelling (coverage ≠ threat score, observed/inferred split) and targeting map (victimology-only, source-attributed, no actor-origin implication); stale-assessment indicator.
- **Phase 6**: report template must include assumptions, gaps, review date sections; auto-label from evidence `kind`; most-restrictive-TLP computation on export.

---

## 4. Gaps & collection needs (platform-level)

1. **Independence measurement**: how the platform will decide two records are independently collected is a design question with no answer yet — it depends on source lineage depth upstream feeds actually expose (MISP `original_source` is self-asserted). Analysts must be able to override groupings manually.
2. **Taxonomies unchosen**: sector/vertical taxonomy, classification enum values, relationship-type registry and country codes are all undefined; free-text will silently break correlation rules and report labelling. Needs a decision (e.g., MITRE ATT&CK industry sectors + ISO 3166) recorded as an ADR before Phase 2.
3. **Historical assessment reproducibility**: without weight-set versioning (M5), the "how the picture changed over time" story promised to analysts is not reconstructable after any reconfiguration.
4. **What would raise confidence in J1–J5**: seeing the Phase 2/3 task decomposition in TASKS.md with the acceptance criteria above; a data-engineer review (P0-11) independently flagging C1/C2; negative-test specs for weak-signal attribution.
5. **What would falsify J2**: an ADR or roadmap amendment stating analyst-gated merges — I found none in any doc reviewed, but P0-11/P0-12 may add one before consolidation.

## 5. What is right (keep it)

Concrete praise so consolidation doesn't "fix" these: `observed|inferred` + version-pinned TechniqueMapping (§4); immutable assessment history; non-anonymous correlations with reasoning text and created_by rule id (§4); TLP preserved end-to-end (§6, standards §8); Phase 4's negative-test acceptance gate for weak-signal attribution; provenance columns on every externally-sourced row (§4 + standards §2). These are the platform's analytical spine — the deficiencies above are about completing it, not replacing it.

---
*Author: cti-analyst (subagent) · 2026-11-29 · Review due: at Phase 2 task decomposition (PM to re-check C1–C4 closure).*
