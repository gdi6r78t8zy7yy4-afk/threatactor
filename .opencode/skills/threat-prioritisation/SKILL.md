---
name: Threat Prioritisation
description: Configurable threat assessment model — capability, intent, opportunity, target relevance and activity scored separately with rationale; prioritisation without collapsing to one opaque number. Use for scoring actors/campaigns or ranking threats.
---

# Threat Prioritisation

## Scoring dimensions (each 0–4 scale + written rationale + evidence refs)
- **Capability:** sophistication, resources, access methods, malware/tooling quality.
- **Intent:** stated/assessed objectives vs our profile; motivation confirmation status matters.
- **Opportunity:** exposure of likely targets (internet-facing assets, sector position, recent vulns exploited).
- **Target relevance:** overlap between actor's known victimology and protected scope (sectors/countries/orgs configured).
- **Activity:** recency and tempo of observed operations (last 90d vs historical baseline).

## Rules
1. Dimensions stay separate in UI/API outputs; a composite priority score may be computed from configurable weights but must render with its component breakdown and weight set version — never alone.
2. Every persisted assessment carries: per-dimension score, rationale, evidence refs, confidence, assessor (user|system rule id), assessed_at, review_due. History is append-only; show how the picture changed over time.
3. System-generated scores are labelled `system` and always re-assessable by an analyst whose override supersedes with reason recorded.
4. KEV-listed vulns exploited by an actor in scope raise Opportunity automatically — cite the KEV entry as evidence, don't just bump a number silently.

## Anti-patterns to reject in review
- Ranking driven mostly by technique count (breadth ≠ threat).
- Stale assessments (>review_due) presented as current.
- Composite scores without visible weights/components.

## Output format
Dimension table (score · rationale · evidence · confidence) → composite with weight-set reference → priority band (Critical/High/Moderate/Low/Watch, thresholds from config) → recommended actions + review date.
