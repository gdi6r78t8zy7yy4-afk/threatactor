import { describe, expect, it } from "vitest";

import {
  buildFlowGraph, hiddenNeighbourCount, mergeGraphs, type GraphPayload,
} from "../src/features/actorGraph";

// P5-06 graph model: deterministic layout + two visual encodings that must never be confused —
// confidence tier sets the stroke COLOUR; review state (pending) sets the DASH pattern.

const payload: GraphPayload = {
  root_id: "a", depth: 2,
  nodes: [
    { id: "a", type: "threat_actor", label: "Root", truncated: false, degree_total: 3 },
    { id: "b", type: "campaign", label: "Camp", truncated: true, degree_total: 9 },
    { id: "c", type: "threat_actor", label: "Peer", truncated: false, degree_total: 1 },
  ],
  edges: [
    { id: "e1", src_type: "threat_actor", src_id: "a", dst_type: "campaign", dst_id: "b", edge_type: "same-campaign", confidence: "confirmed", review_state: "accepted" },
    { id: "e2", src_type: "threat_actor", src_id: "c", dst_type: "campaign", dst_id: "b", edge_type: "same-campaign", confidence: "suspected", review_state: "pending" },
  ],
  truncated: true,
};

describe("graph model (P5-06)", () => {
  it("colours edges by confidence tier and dashes pending ones regardless of tier", () => {
    const flow = buildFlowGraph(payload);
    const e1 = flow.edges.find((e) => e.id === "e1")!;
    const e2 = flow.edges.find((e) => e.id === "e2")!;

    // confirmed vs suspected → different stroke colours.
    expect(e1.style?.stroke).not.toEqual(e2.style?.stroke);
    // pending is encoded by DASH, independent of the confidence colour ramp.
    expect(e2.style?.strokeDasharray).toBeTruthy();
    expect(e1.style?.strokeDasharray ?? null).toBeNull();
  });

  it("computes hidden neighbours from degree_total vs rendered adjacency", () => {
    // Server semantics: shown = edges touching the node in this payload (mirrors graph_service).
    // b shows 2 of 9 → 7 hidden; a shows 1 of 3 → 2 hidden; c is complete.
    expect(hiddenNeighbourCount(payload)).toBe(9);
  });

  it("merges an expansion payload without duplicating nodes or edges", () => {
    const extra: GraphPayload = {
      root_id: "b", depth: 1,
      nodes: [
        { id: "b", type: "campaign", label: "Camp", truncated: false, degree_total: 2 },
        { id: "d", type: "threat_actor", label: "New Peer", truncated: false, degree_total: 1 },
      ],
      edges: [
        { id: "e3", src_type: "threat_actor", src_id: "d", dst_type: "campaign", dst_id: "b", edge_type: "same-campaign", confidence: "assessed", review_state: "accepted" },
      ],
      truncated: false,
    };
    const merged = mergeGraphs(payload, extra);

    expect(merged.nodes.map((n) => n.id)).toEqual(["a", "b", "c", "d"]);
    expect(merged.edges.map((e) => e.id).sort()).toEqual(["e1", "e2", "e3"]);
    // Expansion clears b's truncation flag (its neighbourhood is now fully rendered locally).
    expect(merged.nodes.find((n) => n.id === "b")!.truncated).toBe(false);
  });

  it("lays out deterministically: root centred, neighbours on rings by BFS depth", () => {
    const flow = buildFlowGraph(payload);
    const pos = Object.fromEntries(flow.nodes.map((n) => [n.id, n.position]));
    expect(pos.a).toEqual({ x: 350, y: 180 }); // root fixed
    // b is depth-1; c hangs off b → depth-2 ring at twice the radius.
    const r = (id: string) => Math.hypot(pos[id].x - 350, pos[id].y - 180);
    expect(Math.round(r("b"))).toBe(120);
    expect(Math.round(r("c"))).toBe(240);
    // Same input → identical output (no randomness between renders).
    const again = buildFlowGraph(payload);
    expect(again.nodes.map((n) => n.position)).toEqual(flow.nodes.map((n) => n.position));
  });
});
