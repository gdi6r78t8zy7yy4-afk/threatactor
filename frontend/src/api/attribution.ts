/** Attribution statement reads (P4-05 domain) for the workspace Attribution tab. */

import { apiJson } from "./client";

export interface AttributionStatementRow {
  id: string;
  question: string;
  subject_actor_id: string;
  level: string;
  hypotheses: Record<string, unknown>[];
  ach_matrix: Record<string, unknown> | null;
  alternatives_considered: string | null;
  analyst_id: string;
  evidence_ids: string[];
  created_at: string;
  updated_at: string;
}

export function listAttributionStatements(
  actorId: string,
): Promise<{ total: number; items: AttributionStatementRow[] }> {
  return apiJson<{ total: number; items: AttributionStatementRow[] }>(
    `/api/v1/attribution-statements?actor_id=${encodeURIComponent(actorId)}`,
  );
}
