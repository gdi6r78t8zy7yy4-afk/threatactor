/**
 * Graph view-model for the actor workspace canvas (P5-06). Pure and deterministic so the two
 * visual encodings stay provably distinct: confidence tier sets stroke COLOUR, review state
 * (pending) sets the DASH pattern. Layout is a fixed concentric-ring BFS — identical payloads
 * always render identically (no edge/node shuffling between polls).
 */

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  truncated: boolean;
  degree_total: number;
}

export interface GraphEdge {
  id: string;
  src_type: string;
  src_id: string;
  dst_type: string;
  dst_id: string;
  edge_type: string;
  confidence: string;
  review_state: string;
}

export interface GraphPayload {
  root_id: string;
  depth: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

/** Confidence tier → stroke colour. Three tiers, three hues — never a gradient guess. */
const TIER_STROKE: Record<string, string> = {
  confirmed: "#10b981", // emerald
  assessed: "#38bdf8", // sky
  suspected: "#a78bfa", // violet
};

export interface FlowNode {
  id: string;
  position: { x: number; y: number };
  data: { label: string; truncated: boolean };
  style?: Record<string, unknown>;
}

export interface FlowEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  style?: { stroke: string; strokeDasharray?: string };
}

const ROOT = { x: 350, y: 180 };
const RING_STEP = 120;

/** BFS depth per node id over the undirected edge set (root = 0). */
function depths(g: GraphPayload): Map<string, number> {
  const adj = new Map<string, string[]>();
  for (const e of g.edges) {
    for (const [a, b] of [[e.src_id, e.dst_id], [e.dst_id, e.src_id]] as const) {
      adj.set(a, [...(adj.get(a) ?? []), b]);
    }
  }
  const d = new Map<string, number>([[g.root_id, 0]]);
  let frontier = [g.root_id];
  while (frontier.length > 0) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const nb of adj.get(id) ?? []) {
        if (!d.has(nb)) {
          d.set(nb, (d.get(id) as number) + 1);
          next.push(nb);
        }
      }
    }
    frontier = next;
  }
  return d;
}

export function buildFlowGraph(g: GraphPayload): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const d = depths(g);
  const rings = new Map<number, number>(); // depth → index within ring (deterministic by payload order)
  const ringSizes = new Map<number, number>();
  for (const n of g.nodes) {
    const dep = d.get(n.id) ?? 1; // disconnected orphans sit on the first ring — visible, not hidden
    ringSizes.set(dep, (ringSizes.get(dep) ?? 0) + 1);
  }

  const nodes: FlowNode[] = g.nodes.map((n) => {
    const dep = d.get(n.id) ?? 1;
    let position = ROOT;
    if (dep > 0) {
      const idx = rings.get(dep) ?? 0;
      rings.set(dep, idx + 1);
      const size = ringSizes.get(dep) as number;
      const angle = (idx / size) * Math.PI * 2 - Math.PI / 2;
      position = {
        x: Math.round(ROOT.x + RING_STEP * dep * Math.cos(angle)),
        y: Math.round(ROOT.y + RING_STEP * dep * Math.sin(angle)),
      };
    }
    return {
      id: n.id,
      position,
      data: { label: n.label, truncated: n.truncated },
      // Truncated nodes get a dashed border — the canvas itself says "there is more here".
      style: n.truncated ? { borderStyle: "dashed", borderColor: "#f59e0b" } : undefined,
    };
  });

  const edges: FlowEdge[] = g.edges.map((e) => ({
    id: e.id,
    source: e.src_id,
    target: e.dst_id,
    label: e.edge_type,
    style: {
      stroke: TIER_STROKE[e.confidence] ?? "#64748b",
      // Pending is the dash channel — orthogonal to the confidence colour ramp.
      ...(e.review_state === "pending" ? { strokeDasharray: "6 4" } : {}),
    },
  }));

  return { nodes, edges };
}

/**
 * Hidden neighbours = Σ max(0, degree_total − rendered-edge-count). Edge counting mirrors
 * graph_service's own `shown` accounting so the banner never disagrees with the server.
 */
export function hiddenNeighbourCount(g: GraphPayload): number {
  const shown = new Map<string, number>();
  for (const e of g.edges) {
    shown.set(e.src_id, (shown.get(e.src_id) ?? 0) + 1);
    shown.set(e.dst_id, (shown.get(e.dst_id) ?? 0) + 1);
  }
  return g.nodes.reduce(
    (acc, n) => acc + Math.max(0, n.degree_total - (shown.get(n.id) ?? 0)),
    0,
  );
}

/** Merge an expansion payload: dedupe by id; the expanded root's truncation flag clears. */
export function mergeGraphs(base: GraphPayload, extra: GraphPayload): GraphPayload {
  const seen = new Set(base.nodes.map((n) => n.id));
  const nodes = [
    ...base.nodes.map((n) => (n.id === extra.root_id ? { ...n, truncated: false } : n)),
    ...extra.nodes.filter((n) => !seen.has(n.id)).map((n) => ({ ...n })),
  ];
  const edgeSeen = new Set(base.edges.map((e) => e.id));
  const edges = [...base.edges, ...extra.edges.filter((e) => !edgeSeen.has(e.id))];
  return { root_id: base.root_id, depth: Math.max(base.depth, extra.depth), nodes, edges, truncated: false };
}
