/**
 * Ingestion health API surface (P3-07). Run log + source reliability reads for every role;
 * manual trigger is admin-only server-side and only rendered to admins here. CSRF/session
 * guarantees apply via apiJson like everywhere else.
 */

import { apiJson } from "./client";

export interface RunRow {
  id: string;
  connector: string;
  status: "running" | "success" | "partial" | "failed";
  trigger: string;
  started_at: string;
  finished_at: string | null;
  records_ingested: number;
  error_summary: string | null;
}

export interface RunPage {
  total: number;
  items: RunRow[];
  connectors: string[]; // registry names — drives admin trigger controls
}

export interface SourceRow {
  id: string;
  publisher: string;
  kind: string;
  reliability: string | null; // Admiralty letter displayed verbatim (rule 4)
  credibility: string | null;
  url: string | null;
}

export interface TriggerResult {
  run_id: string;
  connector: string;
  status: string;
  records_ingested: number;
  error_summary: string | null;
}

export function listRuns(status?: string): Promise<RunPage> {
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  return apiJson<RunPage>(`/api/v1/collection-runs${qs}`);
}

export function triggerRun(name: string): Promise<TriggerResult> {
  return apiJson<TriggerResult>(`/api/v1/collection-runs/${name}/trigger`, { method: "POST" });
}

export function listSources(): Promise<{ items: SourceRow[] }> {
  return apiJson<{ items: SourceRow[] }>("/api/v1/sources");
}
