# Frontend Feasibility Review — P0-10

Scope: ARCHITECTURE §5 (Frontend structure), DEVELOPMENT_STANDARDS §3 (Frontend standards). No code written.

## Judgements

1. **State split is directionally right but under-specified.** TanStack Query for server state / Zustand
   for UI-only state matches the house pattern and is feasible as stated. What is missing is the third
   category every analytical UI needs: **URL state**. Filters, date ranges, selected entity, matrix tactic
   selection and graph focus node must be serialised to the query string — analysts share links during triage,
   and a Zustand-only filter model makes views non-shareable, non-refresh-safe and non-bookmarkable. Also
   absent: query-key taxonomy, `staleTime`/`gcTime` policy, invalidation rules across resources (an actor
   assessment write touches Actor detail, Overview, Graph and the ATT&CK matrix simultaneously), and whether
   saved layouts are server state or browser state.
2. **React Flow is feasible at analytical scale only with a hard partial-result contract.** React Flow renders
   thousands of nodes acceptably if node components stay cheap (memoised, no rich DOM per node) and layout runs
   off the main thread — but it has no opinion on *which* nodes exist. A depth-capped/truncated backend graph is
   an analytical-integrity hazard: a neighbourhood that silently shows 200 of 1400 edges reads as "no further
   relationships". The UI contract must be explicit (see Required changes). Layout engine is unspecified; needs
   elkjs in a Web Worker, or server-supplied coordinates cached per saved view.
3. **ATT&CK matrix via ECharts heatmap: feasible.** ~200 techniques × 14 tactics is trivially small for ECharts.
   Two real frictions: (a) tactic columns have unequal technique counts — a plain cartesian heatmap leaves holes or
   forces uniform padding, so use per-tactic sub-grids / custom series rather than one `heatmap` grid; (b) canvas
   rendering gives no keyboard access and no DOM to test. Observed vs inferred cannot ride on the same colour ramp
   as coverage intensity — it needs a second channel (border style/glyph + patterned fill), mapped to design tokens,
   or the view violates the observed-vs-inferred rule while also failing colour-blind users. Drill-down is
   straightforward: `click` → `dataIndex` → technique id + evidence ids → route to evidence panel; tooltip must carry
   confidence and last-seen date.
4. **Dashboard widgets: react-grid-layout** (MIT, maintained, responsive breakpoints) over gridstack.js — it is the
   lower-risk choice with React bindings already typed. Persistence shape needs a versioned schema and a split:
   saved config = server state via TanStack Query mutations; in-flight drag/resize = ephemeral Zustand draft only.
5. **MapLibre is not justified for MVP.** ~130KB+ gz, style/tile hosting or provider credentials, dark-theme styling
   work, and an egress question (IP→geo lookups leaving the platform conflicts with connector egress caps). CTI
   targeting data is country/sector granularity; ECharts `geo` + a bundled TopoJSON world atlas reuses a dependency
   we already ship at near-zero marginal cost. Defer MapLibre to Phase 2 unless sub-national or point-level
   infrastructure clustering is a confirmed requirement.
6. **Testability as written is weak.** §3 mandates Vitest + RTL, but the three highest-value visuals (graph, matrix,
   map) are canvas/SVG renderers that jsdom cannot meaningfully assert on. Without an explicit "logic out of
   components" rule, teams will either skip tests or write snapshot-only tests that prove nothing.

## Deficiencies

| Grade | Finding | Ref |
| --- | --- | --- |
| Critical | No partial-result/truncation contract for graph queries; silent under-representation is an analytical-integrity failure, not a UX nit | ARCH §5 (Graph) |
| Critical | Observed/inferred encoding undefined for matrix and graph edges; single colour ramp cannot carry both coverage and epistemic status | ARCH §5; STD §3 (severity/confidence via shared components) |
| Major | Filters/layout named as Zustand "UI state" with no URL serialisation → views not shareable, refresh loses context | ARCH §5 line 80 |
| Major | No query-key convention, `staleTime` policy or cross-resource invalidation rules; standards forbid ad-hoc fetch but give no cache contract to build on | STD §3 line 31 |
| Major | No testability strategy for canvas/SVG visuals (no logic-extraction rule, no MSW/API-mock layer, Playwright smoke scope per phase undefined) | STD §3 line 34 |
| Major | Widget/dashboard persistence location and schema unspecified ("layout" is one word); no versioning or unknown-widget tolerance | ARCH §5 line 80 |
| Minor | MapLibre named implicitly by the stack list with no cost/benefit for MVP granularity | ARCH §5 |
| Minor | Accessibility of canvas charts (keyboard drill-down, table fallback) unaddressed anywhere in frontend standards | STD §3 |
| Minor | Graph layout engine and threading unspecified; main-thread dagre will jank at depth 2–3 on dense actors | ARCH §5 line 81 |

## Required changes

1. Add a **graph response contract**: `nodes[]`, `edges[]`, `truncated: true/false`, `limit`, per-node
   `degree_total` vs `degree_returned`, and stable entity ids so multiple depth-limited queries merge in cache.
   UI must render a persistent "showing N of M relationships" banner plus an explicit *expand* affordance on
   nodes with hidden degree — never an implicit full-graph load.
2. Define an **epistemic encoding spec** as design tokens: one channel for severity/coverage, a visually distinct
   second channel (pattern/border/glyph) for observed vs inferred and confirmed/assessed/suspected; shared legend
   component used by matrix, graph and relationship lists.
3. Split state into three tiers in §5: server (TanStack Query), URL-serialised analytical context (router),
   ephemeral UI draft (Zustand). Publish the query-key taxonomy (`['actors', id]`, `['graph', focusId, depth, filters]`…)
   and default `staleTime` per resource class.
4. Specify widget persistence: `{version, widgets:[{id,type,x,y,w,h,config}], filters}` stored server-side per user,
   migrated on load, unknown types rendered as a placeholder card; each widget owns its query key so it loads/errors independently.
5. Replace MapLibre with ECharts `geo` for MVP targeting; record the deferral in DECISIONS.md with the trigger that would reverse it.
6. Add to STD §3: intelligence logic (binning, matrix cell computation, truncation flags, layout transforms) lives in
   pure modules tested against fixtures; chart components stay thin and are covered by Playwright smoke only; MSW for API mocks; axe check on the matrix and graph routes.
