/** Campaign reads (P5-03 feeds) consumed by the dashboard widget. */

import { apiJson } from "./client";

export interface CampaignRow {
  id: string;
  name: string;
  description: string | null;
  is_active: boolean;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export function listCampaigns(limit = 5): Promise<{ total: number; items: CampaignRow[] }> {
  return apiJson<{ total: number; items: CampaignRow[] }>(`/api/v1/campaigns?limit=${limit}`);
}
