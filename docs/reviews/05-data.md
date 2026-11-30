# Data-Model Review — ARCHITECTURE §4, ROADMAP Phase 3 (P0-11)

## Judgements
1. §4 is a good entity list but not yet a data model: no keys, match strategies or merge/revision
   lineage are specified, and Phase 3 makes ingestion+resolution the first hard DB problem. Resolve now.
2. "Nothing is silently overwritten" (§4) is unenforceable without explicit merge/supersede tables —
   add them in the Alembic baseline (Phase 1), not retrofitted in Phase 3.
3. Postgres-only graph strategy (§7, §9) is correct for MVP; it needs deliberate index/CTE design now.

## Deficiencies
**Critical**
- C1 (§4): No entity-resolution design — dedup "keyed on source identity" (§3) only prevents intra-source
  duplication; cross-source actor/malware collisions undefined, and Phase 3 acceptance demands idempotent dedup.
- C2 (§4): Actor merge has no workflow: analyst approval, reversibility, or evidence trail are absent.
- C3 (§4): Relationship has confidence tier but no review state — dismissed correlations will be re-minted
  by the next rule run (Phase 4 "explainable rules" + Phase 5 graph filters both need this).

**Major**
- M1 (§4 Evidence): No reliability grade and no upstream-source grouping → cannot count independent sources;
  §5 analyst rule 1 ("never auto-attribute from shared signals") is unverifiable without it.
- M2 (§4 Assessment): "New row per revision" lacks a supersedes chain, assessor type (human|rule), override
  reason, and weight-set version — Phase 4 configurable weights will silently invalidate history comparison.
- M3 (§4 polymorphic Evidence link): `(entity_type, entity_id)` polymorphism loses FK integrity; acceptable
  only with per-type join tables or a shared `entity` base table.
- M4 (§7/§9): No FTS language/config, no index list, no retention story for CollectionRun/Evidence growth.

**Minor**
- m1: TechniqueMapping needs ATT&CK version column pinned at write time (open question §9) — store `spec_version`.
- m2: TLP marking should be a controlled enum + inherited default from source, not free text (§4/§6).

## Required changes
1. **Match keys per type** (deterministic first, fuzzy second; store `match_key` generated column):
   CVE→`cve_id`; Technique→`attack_id+spec_version`; Domain→lowercase FQDN; IP→`ip+port+proto`;
   Malware→STIX `name`+`product` exact then alias-graph candidates; Actor→external-ID graph only
   (MISP galaxy/ATT&CK id), **never** fuzzy auto-merge. Fuzzy = candidate rows, humans decide.
2. **Merge workflow** (C1/C2): keep both rows; `entity_merge(id, primary_id, duplicate_id, status
   pending|approved|rejected, approved_by, evidence_ids[], reason, created_at)` +
   `alias_claim(entity_type, alias, merged_into)`. Reversible = tombstone the duplicate via
   `merged_into_id` (nullable self-FK), never DELETE; un-merge clears FK and replays link re-pointing.
3. **Evidence lineage** (M1): add `reliability` (A–F Admiralty), `source_confidence`,
   `upstream_source` (FK, nullable — publisher vs original reporter), and uniqueness on
   `(source_id, source_ref)` for idempotent upsert. Independence count = DISTINCT upstream_source per claim.
4. **Relationship state machine** (C3): add `review_state pending|accepted|rejected|suppressed`,
   `rule_id`, `rule_version`, `evidence_ids[]`, `reasoning`. Suppression table keyed on the rule's
   deterministic edge signature `(src_type,src_id,dst_type,dst_id,type)` so re-runs skip dismissed edges;
   supersede (new row + `supersedes_id`), never delete. Partial unique index while pending:
   `UNIQUE(src,dst,type) WHERE review_state IN ('pending','accepted')`.
5. **Assessment lineage** (M2): add `supersedes_id` self-FK, `assessor_type human|rule`,
   `override_reason` (NOT NULL when superseding a higher-confidence row), `weights_version` FK to
   `scoring_weights_set(version, params jsonb, activated_at)`.
6. **Postgres specifics** (§7/§9): real columns for anything filtered/joined (state, tier, tlp, dates);
   JSONB only for source-native payloads (`raw_record`) and genuinely flexible metadata. FTS: `tsvector`
   generated column + GIN on actors/reports; consider `pg_trgm` for alias fuzzy candidates. Graph CTEs:
   btree composite indexes `(src_type,src_id)` and `(dst_type,dst_id)` on relationship, plus covering
   INCLUDE of confidence/state; cap recursion depth in graph_service. Retention: partition `collection_run`,
   `audit_log`, raw payloads by month (pg_partman later); Evidence kept indefinitely — it is the audit trail.
