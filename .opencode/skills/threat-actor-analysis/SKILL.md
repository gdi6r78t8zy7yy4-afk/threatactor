---
name: Threat Actor Analysis
description: Standardised threat actor profiling — identification, classification, motivation/intent, capability, targeting and evidence-based assessment. Use when creating/reviewing actor profiles or assessments.
---

# Threat Actor Analysis

Enforce this structure for every actor profile or assessment task. Missing sections are intelligence gaps — record them explicitly; never fill with speculation presented as fact.

## Profiling checklist (all fields carry evidence refs + timestamps)
1. **Identification:** primary name, aliases (+ source of each alias), external tracking IDs, associated groups, first/last observed, activity status.
2. **Classification:** nation-state / state-sponsored / cybercrime / hacktivist / insider / other. Basis must be behavioural or sourced evidence — never geographic origin or political assumption. State confidence.
3. **Motivation & intent:** each motivation tagged confirmed | assessed | unknown with supporting evidence. Multiple motivations allowed; rank them.
4. **Targeting:** countries, regions, sectors (incl. critical infrastructure verticals), org types, technology platforms. Note victimology pattern and selectivity.
5. **Capabilities:** malware, tools, exploits, infrastructure, exploited vulns, techniques (→ ATT&CK skill), sophistication, resources, persistence, access methods.
6. **Assessment block:** capability / intent / opportunity / target relevance / activity scored separately with rationale each; overall threat assessment expressed as key judgements + IC confidence language — never a single opaque number.

## Hard rules
- Every judgement line cites evidence (source record ref) or is labelled `analyst inference`.
- Facts vs source claims vs assessments vs hypotheses are marked distinctly.
- Include: what would change this assessment, and current collection gaps.
- Confidence scale: almost certain / highly likely / moderately likely / roughly even / unlikely / highly unlikely (+ rationale for the level chosen).

## Output format
Profile sections 1–6 in order → Key Judgements table (judgement · confidence · basis) → Gaps & review date. Any assessment persisted to the platform must carry score, rationale, evidence refs, confidence, assessor, assessed_at, review_due.
