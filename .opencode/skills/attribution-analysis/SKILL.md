---
name: Attribution Analysis
description: Defensible attribution discipline — competing hypotheses, source validation, independent corroboration, alternative explanations, observed/inferred separation. Use before linking activity to any named actor.
---

# Attribution Analysis

Attribution is the hardest claim in CTI. This skill gates every "who did it" statement.

## Mandatory preconditions before raising attribution confidence above `suspected`
1. **Multiple competing hypotheses** formally compared via ACH (see intelligence-assessment) — including "unaffiliated actors", "false flag", "compromised infrastructure", "unknown".
2. **Source validation:** each key piece traced to primary source; reliability graded; no single-source attribution at high confidence ever.
3. **Independent corroboration:** ≥2 evidence lines from genuinely independent collection paths (shared upstream feeds are not independent).
4. **Alternative explanations addressed:** for each, state what was checked and why it remains less consistent — or concede uncertainty.

## Evidence quality ladder (state which tier each item is)
- Tier A: victim-side forensic artefacts / direct observation.
- Tier B: technical telemetry with provenance (sinkholes, sensor captures).
- Tier C: reputable vendor analysis with published evidence.
- Tier D: secondary reporting / social media — leads only, never sole basis.

## Confidence statements for attribution (distinct from general IC scale)
`identified` (Tier A/B + corroboration + alternatives excluded) · `assessed` (strong B/C corroboration, alternatives not fully excluded) · `suspected` (suggestive C/D or single line) · `unknown`.

## Hard rules — violations are Critical review findings
- Shared IP/domain/certificate alone ⇒ max confidence `suspected`, and must note infra may be compromised/shared.
- Shared malware/tooling alone ⇒ `suspected`; code reuse ≠ common authorship (public leakages exist).
- Shared ATT&CK techniques ⇒ not attribution evidence at all — ubiquitous behaviours score zero diagnostic value.
- Observed vs inferred activity kept separate throughout; historical attributions are superseded with notes, never deleted.

## Output format
Question · Hypotheses + ACH summary · Evidence table (item · tier · reliability · independence group) · Attribution statement + confidence level · Alternatives considered · What would change the assessment.
