---
name: STIX/TAXII Integration
description: STIX 2.1 object handling and TAXII 2.1 server/client work — import/export, bundle validation, mapping to internal model with provenance. Use for any structured-intelligence exchange feature.
---

# STIX/TAXII Integration

## Standards discipline
- Target **STIX 2.1** (spec: OASIS stix-v2.1). Validate every imported bundle against the JSON schema before touching the DB; reject invalid objects with per-object error reports, never partial silent ingestion.
- TAXII 2.1 (TAXII over HTTP): discovery → collections → `GET /collections/{id}/objects` with range/`date_added` filters; honour pagination and `X-TAXII-*` headers as documented — no invented endpoints.

## Object mapping rules (import)
- STIX Domain Objects map to internal entities: `intrusion-set`→ThreatActor candidate, `campaign`→Campaign, `malware`/`tool`→Malware/Tool, `indicator`+observables→Infrastructure/IOC, `vulnerability`→Vulnerability (CVE id from external_ids), `identity`→Organisation/Victim, `relationship`→Relationship.
- Every imported object keeps: bundle id, collection/source, STIX id + modified timestamp, TLP marking (`marking-definition` preserved verbatim; default = instance's lowest sharing level if absent).
- Newer `modified` wins for field updates (append to history); deleted objects are tombstoned, not purged.

## Relationship import rules
STIX `relationship` types carry source confidence hints — map to our tiers conservatively (`suspected` unless corroborated). Never import a STIX attribution as platform-confirmed; it arrives as a sourced claim with provenance.

## Export discipline
Build bundles from platform data: correct `spec_version`, deterministic ids for repeatable exports, include only markings ≤ the requested dissemination level, embed evidence refs in `external_references`. Round-trip test: export → re-import must be idempotent (no duplicates).

## MITRE ATT&CK note
ATT&CK STIX bundles use `x-mitre-*` SDOs — parse tactics/techniques/sub-techniques/software/groups/courses-of-action/mitigations with version recorded from the bundle header; store raw bundle hash for reproducibility.

## Testing duty
Fixture-driven tests: valid bundle, schema-invalid object mid-bundle, relationship to missing ref (dangling), TLP preservation round-trip, TAXII pagination + 429 retry. Live smoke only when a collection is configured; else BLOCKED with reason.
