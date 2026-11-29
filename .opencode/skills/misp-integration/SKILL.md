---
name: MISP Integration
description: MISP REST ingestion/export — events, attributes, objects, galaxies, sharing groups, correlation and provenance. Use when building or reviewing any MISP connector work.
---

# MISP Integration

## API discipline (documented endpoints only)
- Base: `GET /events`, `/events/<id>`, `/attributes`, `/objects`, `/galaxies`, `/organisations`, `/shadow_attributes`; auth via `Authorization: <apikey>` header; accept `application/json`.
- Never assume instance parity: capabilities, taxonomy/galaxy versions and sharing-group visibility differ per instance. Probe `/servers/queryVersion` or similar documented capability endpoints at connector startup and degrade gracefully.
- Respect rate limits: paginate (`page`/`limit`), backoff on 429/5xx, resumable cursor state persisted per source so interrupted runs continue without re-fetching everything.

## Ingestion mapping rules
- MISP Event → IntelligenceRecord (provenance: instance URL, event UUID, org, timestamp, distribution level).
- Attribute → typed Indicator with object_relation preserved; data category + MISP `to_ids` retained for downstream policy.
- Object + ObjectReference → structured entity/relationship preserving internal relationships; Galaxy clusters → classification tags (threat-actor cluster names are *candidate* aliases only — never auto-link to platform actors).
- Distribution/sharing-group restrictions map to TLP/handling markings verbatim; restricted events must not appear in exports/reports above their marking.

## Correlation & dedup
Use MISP event UUID + attribute UUID as idempotency keys. Surface MISP's own correlations as `suspected` links with the instance as source — platform-side correlation rules still apply independently.

## Export discipline
Export builds events/attributes from platform entities with our org metadata; never leak other tenants'/sources' restricted data into an export without explicit analyst action per marking level.

## Testing duty
Connector tests use recorded fixture JSON (real shapes, scrubbed of credentials) covering: full event w/ objects+galaxies, partial fetch failure mid-pagination, 429 retry path, malformed attribute types. One live smoke test against a configured instance when creds exist — otherwise mark BLOCKED honestly.
