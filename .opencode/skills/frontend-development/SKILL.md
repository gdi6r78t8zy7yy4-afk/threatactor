---
name: Frontend Development
description: React/TS/Vite conventions — TanStack Query data flow, Zustand UI state, analytical visualisations (ECharts, React Flow, MapLibre), dark SOC theme tokens, async states. Use when building or reviewing any frontend feature.
---

# Frontend Development

## Data & state discipline
- All server data through TanStack Query hooks (`useActors`, `useActor(id)`…) with stable query keys; mutations invalidate affected keys — no manual setState after mutation.
- Zustand only for UI state (filters, widget layout, selected tabs); persisted slices where user config must survive reload (dashboard layouts).
- TypeScript strict; API types generated or mirrored from backend schemas — never hand-widened to `any`.

## Async UX contract (every view)
Loading skeleton/spinner · error state with retry action · empty state that explains why (no data vs no permission vs not configured). These three states are acceptance criteria, not polish.

## Visualisation rules (analytical tool — no decoration)
- Every chart answers an analyst question; if it doesn't change a decision, delete it.
- Severity/confidence/TLP use shared design tokens only (colours defined once in Tailwind config); legend always present for encoded meanings.
- Graph (React Flow): node type shapes/labels distinct; edge style encodes confidence tier (confirmed solid / assessed dashed / suspected dotted) — never rely on proximity implying relationship; click-through to evidence panel required.
- ATT&CK matrix: observed vs inferred cells visually distinguishable; cell click → technique detail with evidence list.
- MapLibre maps show targeting/infrastructure context with clear disclaimer that geo-location of IPs is approximate.

## Performance & a11y
Route-level code splitting for heavy views (graph, map) · virtualise long lists · debounce search inputs (300ms) · keyboard navigation + aria labels on interactive controls · respect reduced-motion for animations.

## Tests
Vitest+RTL for hooks/logic/interaction tests committed before implementation; cover the three async states and one permission-denied case per new view. `npm run build` must stay clean — bundle warnings reported, not hidden.
