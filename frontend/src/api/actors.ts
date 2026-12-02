/**
 * Typed actor API surface (P2-05). All calls go through apiJson so the session/CSRF/refresh
 * guarantees apply; envelope errors arrive as ApiError with code+message only. Query keys for
 * every hook live in qk — components must not hand-build keys.
 */

import { apiJson } from "./client";

export interface ActorRow {
  id: string;
  name: string;
  description: string | null;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface AliasRow {
  id: string;
  alias: string;
  source_name: string; // provenance (rule 4) — always displayed with the alias
  source_url: string | null;
  note: string | null;
  collected_at: string;
}

export interface ExternalIdRow {
  id: string;
  scheme: string;
  value: string;
  url: string | null;
}

export interface MotivationRow {
  id: string;
  motivation: string;
  confidence: string;
  note: string | null;
}

export interface TargetRow {
  id: string;
  target_kind: string;
  value: string;
  note: string | null;
}

export interface CapabilityRow {
  id: string;
  name: string;
  tier_confidence: string;
  first_seen: string | null;
  last_seen: string | null;
  note: string | null;
}

export interface ActorDetail extends ActorRow {
  aliases: AliasRow[];
  external_ids: ExternalIdRow[];
  motivations: MotivationRow[];
  targets: TargetRow[];
  capabilities: CapabilityRow[];
}

export interface ActorPage {
  items: ActorRow[];
  next_cursor: string | null;
}

export interface EvidenceRef {
  id: string;
  summary: string;
  tlp_marking: string; // preserved verbatim (rule 5) — never downgraded for display
}

export interface AssessmentRow {
  id: string;
  actor_id: string;
  statement: string;
  rationale: string;
  confidence: string;
  assessor_type: string;
  author_id: string | null;
  author_email: string | null;
  supersedes_id: string | null;
  override_reason: string | null;
  weights_version: number | null;
  created_at: string;
  evidence: EvidenceRef[];
}

export interface ActorFilters {
  search?: string;
  cursor?: string;
  include_inactive?: boolean;
}

export function listActors(filters: ActorFilters = {}): Promise<ActorPage> {
  const params = new URLSearchParams();
  if (filters.search) params.set("search", filters.search);
  if (filters.cursor) params.set("cursor", filters.cursor);
  if (filters.include_inactive) params.set("include_inactive", "true");
  const qs = params.toString();
  return apiJson<ActorPage>(`/api/v1/actors${qs ? `?${qs}` : ""}`);
}

export function getActor(id: string): Promise<ActorDetail> {
  return apiJson<ActorDetail>(`/api/v1/actors/${id}`);
}

export function createActor(body: { name: string; description?: string }): Promise<ActorRow> {
  return apiJson<ActorRow>("/api/v1/actors", { method: "POST", body: JSON.stringify(body) });
}

export function updateActor(
  id: string,
  body: { name?: string; description?: string },
): Promise<ActorRow> {
  return apiJson<ActorRow>(`/api/v1/actors/${id}`, { method: "PATCH", body: JSON.stringify(body) });
}

export function listAssessments(actorId: string, includeSuperseded = false): Promise<{ items: AssessmentRow[] }> {
  const qs = includeSuperseded ? "?include_superseded=true" : "";
  return apiJson<{ items: AssessmentRow[] }>(`/api/v1/actors/${actorId}/assessments${qs}`);
}

export function createAssessment(
  actorId: string,
  body: { statement: string; rationale: string; confidence: string },
): Promise<AssessmentRow> {
  return apiJson<AssessmentRow>(`/api/v1/actors/${actorId}/assessments`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}
