/** Technique mapping reads (P4-02/P5-02 feeds) for the workspace Techniques tab. */

import { apiJson } from "./client";

export interface TechniqueMappingRow {
  id: string;
  actor_id: string;
  technique_id: string;
  technique_name: string;
  matrix: string;
  tactic: string;
  inference_basis: "analyst" | "source-asserted" | "rule-derived";
  author_id: string | null;
  first_seen: string | null;
  last_seen: string | null;
  stale: boolean;
  evidence_ids: string[];
}

export function listTechniqueMappings(
  actorId: string,
): Promise<{ total: number; items: TechniqueMappingRow[] }> {
  return apiJson<{ total: number; items: TechniqueMappingRow[] }>(
    `/api/v1/actors/${actorId}/technique-mappings`,
  );
}

export interface MatrixCell {
  technique_id: string;
  technique_name: string;
  /** Provenance channels — deliberately NOT the confidence ramp. */
  channels: ("observed" | "inferred")[];
  mapping_count: number;
  deprecated: boolean;
}

export interface AttackMatrix {
  actor_id: string;
  tactics: { tactic: string; techniques: MatrixCell[] }[];
}

export function getAttackMatrix(actorId: string): Promise<AttackMatrix> {
  return apiJson<AttackMatrix>(`/api/v1/actors/${actorId}/attack-matrix`);
}
