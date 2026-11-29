---
name: Intelligence Assessment
description: Structured analytic techniques — ACH, key assumptions check, indicators & warnings, red team, devil's advocacy, what-if. Use for any assessment, hypothesis comparison or confidence statement.
---

# Intelligence Assessment (Structured Analytic Techniques)

## Confidence language (use exactly these levels + rationale)
Almost certain · Highly likely · Moderately likely · Roughly even · Unlikely · Highly unlikely.
Confidence describes the *judgement*, source reliability is stated separately — never blend them.

## Analysis of Competing Hypotheses (ACH) — required for any attribution or intent question
1. State the question precisely; enumerate mutually exclusive, exhaustive hypotheses (incl. "unknown/other").
2. List evidence items individually (each with source + reliability grade).
3. Matrix: score each hypothesis against each item as Consistent / Inconsistent / Not relevant — score *inconsistency*, not consistency.
4. Identify most diagnostic evidence (the items that discriminate between hypotheses); weight those.
5. Conclusions = the hypothesis surviving most inconsistency on diagnostic evidence; document reasoning trail and residual contradictions explicitly.
6. Save the full matrix — analysts must be able to inspect why a conclusion was reached.

## Other techniques — when to apply
- **Key Assumptions Check:** list every assumption underpinning an assessment; mark each supported|assumed|unverified; state impact if wrong. Run before disseminating any high-confidence judgement.
- **Indicators & Warnings:** define observable precursors per assessed scenario with monitoring hooks.
- **Red Team Analysis:** restate the problem from the adversary's perspective — objectives, constraints, likely courses of action.
- **Devil's Advocacy:** argue the strongest case against the leading hypothesis; if it stands unchallenged, say so and why.
- **What If:** assume an unlikely event occurred; work out implications without asserting probability.

## Hard rules
- Never let a correlation become an attribution conclusion (see attribution-analysis skill).
- Contradictory sources are recorded as contradictions — do not average them away.
- Every disseminated assessment carries: judgements, confidence, evidence refs, assumptions, gaps, collection/review date.
