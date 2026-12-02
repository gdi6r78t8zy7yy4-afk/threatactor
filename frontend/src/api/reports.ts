/**
 * Report domain API surface (P6-06). List/detail reads for every role; create/update/publish
 * are analyst/admin server-side. Section kind vocabulary and reference shape mirror the
 * backend pydantic contract exactly — the UI must not invent looser variants.
 */

import { apiJson } from "./client";

export type ReportType = "strategic" | "operational" | "tactical";
export type ReportStatus = "draft" | "published";
export type SectionKind = "fact" | "claim" | "assessment" | "hypothesis";
export type TlpMarking = "CLEAR" | "GREEN" | "AMBER" | "RED";

export interface ResolvedReference {
  entity_type: string;
  entity_id: string;
  label: string;
}

export interface ReportSectionOut {
  heading: string;
  kind: string;
  text: string;
  references: ResolvedReference[];
}

export interface ReportRow {
  id: string;
  title: string;
  report_type: ReportType;
  tlp: TlpMarking;
  status: ReportStatus;
  sections: ReportSectionOut[];
  created_by: string | null;
  published_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ReportPage {
  total: number;
  items: ReportRow[];
}

export interface SectionInput {
  heading: string;
  kind: SectionKind;
  text: string;
  references: { entity_type: string; entity_id: string }[];
}

export interface ReportCreateBody {
  title: string;
  report_type: ReportType;
  tlp: TlpMarking;
  sections: SectionInput[];
}

export function listReports(filters: {
  report_type?: string; status?: string;
}): Promise<ReportPage> {
  const params = new URLSearchParams();
  if (filters.report_type) params.set("report_type", filters.report_type);
  if (filters.status) params.set("status", filters.status);
  const qs = params.toString() ? `?${params.toString()}` : "";
  return apiJson<ReportPage>(`/api/v1/reports${qs}`);
}

export function createReport(body: ReportCreateBody): Promise<ReportRow> {
  return apiJson<ReportRow>("/api/v1/reports", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function publishReport(id: string): Promise<ReportRow> {
  return apiJson<ReportRow>(`/api/v1/reports/${id}/publish`, { method: "POST" });
}
