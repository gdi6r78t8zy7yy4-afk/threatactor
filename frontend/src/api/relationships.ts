/**
 * Relationship reads + analyst review actions (P5-05 queue). Review is POST with CSRF via
 * apiJson; decisions are accept/reject/suppress per the server contract.
 */

import { apiJson } from "./client";

export interface RelationshipRow {
  id: string;
  src_type: string;
  src_id: string;
  dst_type: string;
  dst_id: string;
  edge_type: string;
  edge_type_version: number;
  directionality: "directed" | "undirected";
  confidence: string;
  review_state: "pending" | "accepted" | "rejected" | "suppressed";
  reviewer_id: string | null;
  reviewed_at: string | null;
  created_by: string;
  asserting_party: string | null;
  rationale: string | null;
  rule_evidence: Record<string, unknown> | null;
  evidence_ids: string[];
  created_at: string;
}

export interface RelationshipFilters {
  review_state?: string;
  limit?: number;
}

export function listRelationships(f: RelationshipFilters): Promise<{ total: number; items: RelationshipRow[] }> {
  const qs = new URLSearchParams();
  if (f.review_state) qs.set("review_state", f.review_state);
  if (f.limit) qs.set("limit", String(f.limit));
  const suffix = qs.toString() ? `?${qs}` : "";
  return apiJson<{ total: number; items: RelationshipRow[] }>(`/api/v1/relationships${suffix}`);
}

export function reviewRelationship(
  id: string,
  decision: "accept" | "reject" | "suppress",
): Promise<RelationshipRow> {
  return apiJson<RelationshipRow>(`/api/v1/relationships/${id}/review`, {
    method: "POST",
    body: JSON.stringify({ decision }),
  });
}
