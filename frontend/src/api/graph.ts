/** Graph feed client (P5-01 contract, P5-06 expand affordance). */

import { apiJson } from "./client";
import type { GraphPayload } from "../features/actorGraph";

export function getActorGraph(actorId: string, depth = 2): Promise<GraphPayload> {
  return apiJson<GraphPayload>(`/api/v1/actors/${actorId}/graph?depth=${depth}`);
}

export function expandEntityGraph(
  entityType: "threat_actor" | "campaign",
  entityId: string,
  depth = 1,
): Promise<GraphPayload> {
  return apiJson<GraphPayload>(`/api/v1/entities/${entityType}/${entityId}/graph?depth=${depth}`);
}
