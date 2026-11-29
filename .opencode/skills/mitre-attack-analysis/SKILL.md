---
name: MITRE ATT&CK Analysis
description: Behaviour mapping to MITRE ATT&CK — technique IDs, version awareness, evidence-backed mappings, observed vs inferred. Use for any ATT&CK mapping, matrix work or technique review.
---

# MITRE ATT&CK Analysis

## Before mapping (mandatory)
- Verify every technique ID against official data (`attack-stix-data` bundle in the platform DB, or attack.mitre.org). Never map from memory; IDs and names change between versions.
- Record the ATT&CK Enterprise version used for the mapping session.
- Determine per candidate: is there direct evidence of the procedure (observed) or is it reasoned from pattern/analyst claim (inferred)?

## Mapping checklist — each mapping must have
1. Technique ID + name (+ sub-technique where applicable; prefer most specific level).
2. Status flag: `observed` | `inferred`. Observed requires evidence of the procedure itself, not just capability availability.
3. Evidence reference (source record / report quote / IOC set) — no evidence, no mapping.
4. Confidence for this mapping with one-line rationale.
5. ATT&CK version at time of mapping; re-validate on version upgrade rather than silently inheriting.

## Common errors to reject in review
- Mapping tactic-level only when sub-technique is evidenced (or vice versa: over-specific without evidence).
- Treating software/tool capability as technique use.
- Copying another vendor's mapping without checking their evidence applies here.
- Silent drift after ATT&CK version updates — deprecated/retired techniques must be superseded, not left dangling.

## Output format
Mapping table: entity · technique ID/name · sub-tech · observed/inferred · confidence · evidence ref · version. Then coverage notes (tactics with no data = gaps) and detection/mitigation opportunities where relevant. Matrix visualisations must distinguish observed vs inferred cells visually.
