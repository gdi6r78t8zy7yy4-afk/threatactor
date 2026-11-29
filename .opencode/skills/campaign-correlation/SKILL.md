---
name: Campaign Correlation
description: Campaign clustering and correlation — temporal, infrastructural, victimological and behavioural signals with explainable evidence. Use when grouping activity or linking campaigns to actors.
---

# Campaign Correlation

A campaign = temporally and operationally coherent set of related intrusions/events. Clustering is a hypothesis generator; analysts approve merges.

## Signals to evaluate (never rely on one alone)
- **Temporal:** activity windows, infrastructure registration/rotation cadence, sleep patterns/timezone hints (weak signal).
- **Infrastructural:** shared domains/IPs/certs/hosting patterns — check for compromise/reuse before treating as same-operator.
- **Victimological:** overlapping target sets, sector focus, lures/themes.
- **Behavioural:** TTP overlap weighted by rarity (common techniques ≈ zero signal; rare combinations matter), tool versions/build artefacts, malware config overlaps.
- **Source-level:** multiple independent reports describing the same intrusion set.

## Correlation output contract — every generated link must carry
Rule id · signal types used · evidence refs per signal · confidence tier (`confirmed`|`assessed`|`suspected`) · reasoning text · created_by (rule or analyst) · review status.

## Merge discipline
- Auto-suggested merges go to an analyst queue with the full evidence bundle; nothing auto-merges actors or campaigns silently.
- Superseded links are marked superseded with pointer + reason — history stays traceable.
- Contradictions between sources (e.g., two vendors disagreeing on campaign scope) are surfaced, not averaged.

## Kill Chain overlay
For each campaign place observed activity across the 7 stages; missing middle stages flag collection gaps; note defensive intervention opportunities per stage.

## Output format
Cluster proposal: member events/campaigns · signals table (signal · evidence · rarity note) · proposed confidence · dissenting/alternative groupings · analyst decision field left OPEN unless brief states a human approved it.
