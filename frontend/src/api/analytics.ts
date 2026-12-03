/** Analytics read feeds for P5-07 views (timeline / targeting / vulnerability overview). */

import { apiJson } from "./client";
import type { CampaignTimelinePayload, TargetingSummary } from "../features/analyticsCharts";

export function getCampaignTimeline(): Promise<CampaignTimelinePayload> {
  return apiJson<CampaignTimelinePayload>("/api/v1/campaigns/timeline");
}

export function getTargetingSummary(sector?: string): Promise<TargetingSummary> {
  const qs = sector ? `?sector=${encodeURIComponent(sector)}` : "";
  return apiJson<TargetingSummary>(`/api/v1/targeting/summary${qs}`);
}

export interface VulnerabilityRow {
  id: string;
  cve_id: string;
  vendor: string | null;
  product: string | null;
  name: string;
  date_added: string;
  due_date: string | null;
  ransomware: boolean;
  kev: boolean;
  cvss_score: number | null;
  epss: number | null;
  epss_percentile: number | null;
}

export interface VulnFilters {
  q?: string;
  kev?: boolean;
  ransomware?: boolean;
}

export function listVulnerabilities(
  f: VulnFilters,
): Promise<{ total: number; items: VulnerabilityRow[] }> {
  const p = new URLSearchParams();
  if (f.q) p.set("q", f.q);
  if (f.kev !== undefined) p.set("kev", String(f.kev));
  if (f.ransomware !== undefined) p.set("ransomware", String(f.ransomware));
  const qs = p.toString();
  return apiJson(`/api/v1/vulnerabilities${qs ? `?${qs}` : ""}`);
}
