/**
 * Query-key taxonomy (ARCH §5). Every TanStack Query key in the app MUST come from here —
 * hierarchical arrays rooted at the resource name. Convention:
 *   qk.<resource>.list(filters?) / .detail(id) / static leaves for singletons.
 * Invalidation map: a mutation invalidates its collection root (e.g. token create/revoke →
 * invalidateQueries({ queryKey: qk.apiTokens.all })); cross-resource invalidation is declared
 * per-mutation next to the hook, never ad-hoc inside components.
 */
export const qk = {
  auth: { me: ["auth", "me"] as const },
  health: { livez: ["health", "livez"] as const, readyz: ["health", "readyz"] as const },
  apiTokens: { all: ["api-tokens"] as const, detail: (id: string) => ["api-tokens", id] as const },
  actors: { all: ["actors"] as const, list: (filters?: Record<string, unknown>) => ["actors", filters ?? {}] as const },
  collectionRuns: { all: ["collection-runs"] as const },
  sources: { all: ["sources"] as const },
  reports: {
    all: ["reports"] as const,
    list: (filters?: Record<string, unknown>) =>
      ["reports", filters ?? {}] as const,
  },
  widgets: { all: ["widgets"] as const },
  dashboardLayout: { key: ["dashboard-layout"] as const },
  // P9-05b: admin backup-status feed (GET /api/v1/ops/backup-status) — singleton leaf.
  ops: { backupStatus: ["ops", "backup-status"] as const },
  topActors: { all: ["top-actors"] as const },
  campaigns: { all: ["campaigns"] as const },
  relationships: {
    all: ["relationships"] as const,
    list: (filters?: Record<string, unknown>) => ["relationships", filters ?? {}] as const,
  },
  actor: {
    detail: (id: string) => ["actor", id] as const,
    assessments: (id: string, includeSuperseded: boolean) =>
      ["actor", id, "assessments", includeSuperseded] as const,
    graph: (id: string, depth: number) => ["actor", id, "graph", depth] as const,
    mappings: (id: string) => ["actor", id, "technique-mappings"] as const,
    matrix: (id: string) => ["actor", id, "attack-matrix"] as const,
  },
  campaignTimeline: ["campaign-timeline"] as const,
  targeting: (sector: string | null) => ["targeting-summary", sector] as const,
  vulnerabilities: (f: Record<string, unknown>) => ["vulnerabilities", f] as const,
  attribution: {
    all: ["attribution-statements"] as const,
    list: (actorId: string) => ["attribution-statements", actorId] as const,
  },
} as const;
