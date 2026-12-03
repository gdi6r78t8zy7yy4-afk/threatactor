/**
 * Dashboard + widget-feed API surface (P5-05). Layout is server-side per user with
 * optimistic concurrency: every PUT carries expected_version; a 409 means another tab won.
 */

import { apiJson } from "./client";

export interface WidgetDef {
  key: string;
  title: string;
  description: string | null;
  default_w: number;
  default_h: number;
  schema_version: number;
  config: Record<string, unknown>;
}

export interface LayoutTile {
  widget_key: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface LayoutResponse {
  layout: LayoutTile[];
  version: number;
}

export interface TopActorRow {
  actor_id: string;
  name: string;
  score: number; // activity dimension only — mirrors scoring_service formula
  rationale: string;
}

export function listWidgets(): Promise<{ total: number; items: WidgetDef[] }> {
  return apiJson<{ total: number; items: WidgetDef[] }>("/api/v1/widgets");
}

export function getLayout(): Promise<LayoutResponse> {
  return apiJson<LayoutResponse>("/api/v1/dashboard/layout");
}

export function putLayout(layout: LayoutTile[], expectedVersion: number): Promise<LayoutResponse> {
  return apiJson<LayoutResponse>("/api/v1/dashboard/layout", {
    method: "PUT",
    body: JSON.stringify({ layout, expected_version: expectedVersion }),
  });
}

export function topActors(limit = 5): Promise<{ dimension: string; items: TopActorRow[] }> {
  return apiJson<{ dimension: string; items: TopActorRow[] }>(
    `/api/v1/analytics/top-actors?limit=${limit}`,
  );
}
