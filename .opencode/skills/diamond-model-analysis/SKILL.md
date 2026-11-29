---
name: Diamond Model Analysis
description: Diamond Model analysis — Adversary, Capability, Infrastructure, Victim relationships, activity threads and infrastructure-reuse investigation. Use when modelling events, campaigns or entity relationships.
---

# Diamond Model Analysis

## Core method
For each event/campaign instance populate the four vertices:
- **Adversary** — who (named actor, cluster, or "unknown" — unknown is a valid state).
- **Capability** — malware, tools, exploits, techniques, TTPs.
- **Infrastructure** — domains, IPs, certs, hosting, delivery mechanisms.
- **Victim** — orgs, sectors, countries, individuals.

Then analyse the edges explicitly: each relationship gets type, directionality where meaningful,
confidence tier (`confirmed` | `assessed` | `suspected`) and evidence reference.

## Investigation framings (use to generate hypotheses, not conclusions)
- Adversary-centric: what capabilities/infra/victims does this actor use over time?
- Capability-centric: who else uses this malware/tool — shared supply or common actor?
- Infrastructure-centric: what else resolved/hosted here? Co-location ≠ identity.
- Victim-centric: who else is targeted similarly, and by whom?

## Temporal & activity threads
Where dates exist, order vertices into activity threads; note infrastructure changes over time
(rotation, migration) as first-class findings — they often mark campaign boundaries or handoffs.

## Hard rules
1. Shared infrastructure may be compromised, rented or coincidental — reuse findings are `suspected` until corroborated independently.
2. Model overlap (shared malware/infra) never merges actors automatically; it creates a reviewable merge candidate with evidence.
3. Every edge in the graph must expose *why* it exists (rule id / analyst note + evidence).

## Output format
Vertices table · Edges table (from → to · type · confidence · evidence) · Activity thread timeline ·
Hypotheses generated (each with falsification test) · Gaps.
