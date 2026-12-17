/**
 * Dashboard grid (P5-05). The board renders the SERVER-SIDE per-user layout; an unsaved
 * board seeds defaults from the widget registry. Add/remove/drag/resize persist via PUT with
 * optimistic expected_version — a 409 (another tab won) refetches rather than clobbering.
 * Every widget owns its loading/error/empty state so one dead feed never takes down the board.
 */

import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GridLayout, type Layout } from "react-grid-layout";
import "react-grid-layout/css/styles.css";

import { ApiError } from "../api/client";
import { getLayout, listWidgets, putLayout, topActors, type LayoutTile, type WidgetDef } from "../api/dashboard";
import { listCampaigns } from "../api/campaigns";
import { listRelationships } from "../api/relationships";
import { listRuns } from "../api/runs";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";
import { BackupStatusWidget } from "../widgets/BackupStatusWidget";

const GRID_COLS = 12;
const ROW_H = 48;

/**
 * Widgets whose feed is admin-only server-side (P9-05b: GET /api/v1/ops/backup-status 403s for
 * non-admins). The server widget catalogue (widget_definition, migration-seeded) has no role
 * column, so visibility is enforced client-side with the platform's role mechanism — the session
 * principal, the same gate RunsPage uses for its admin-only trigger controls and ShellLayout for
 * the admin nav. The server 403s anyway (authority stays server-side); this gate keeps
 * non-admins from ever seeing the entry or firing the request.
 */
const ADMIN_ONLY_WIDGET_KEYS = new Set(["backup-status"]);

function toRgl(tiles: LayoutTile[]): Layout {
  return tiles.map((t) => ({ i: t.widget_key, x: t.x, y: t.y, w: t.w, h: t.h }));
}

function fromRgl(layout: Layout): LayoutTile[] {
  return layout.map((li) => ({ widget_key: li.i, x: li.x, y: li.y, w: li.w, h: li.h }));
}

/** Default board: every registered widget stacked full-width in registry order. */
function defaultTiles(widgets: WidgetDef[]): LayoutTile[] {
  let y = 0;
  return widgets.map((w) => {
    const tile = { widget_key: w.key, x: 0, y, w: Math.min(w.default_w, GRID_COLS), h: w.default_h };
    y += w.default_h;
    return tile;
  });
}

/** Container width for the grid; ResizeObserver when available (jsdom falls back to a fixed board). */
function useMeasuredWidth(fallback = 1200): [RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setWidth(el.clientWidth || fallback);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fallback]);
  return [ref, width];
}

function WidgetCard({
  title,
  onRemove,
  children,
}: {
  title: string;
  /** Omitted for pinned cards (e.g. the admin backup-status widget) that are not part of the
   *  persisted layout and therefore cannot be removed from it. */
  onRemove?: () => void;
  children: ReactNode;
}) {
  return (
    <section
      data-widget
      aria-label={title}
      className="flex h-full flex-col overflow-hidden rounded-lg border border-slate-800 bg-slate-900"
    >
      <header className="flex items-center justify-between border-b border-slate-800 px-3 py-2">
        <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
        {onRemove && (
          <button
            type="button"
            aria-label={`Remove ${title}`}
            onClick={onRemove}
            className="rounded px-1.5 text-slate-500 hover:bg-slate-800 hover:text-slate-200"
          >
            ×
          </button>
        )}
      </header>
      <div className="flex-1 overflow-auto p-3 text-sm text-slate-300">{children}</div>
    </section>
  );
}

function CollectionStatusBody() {
  const runsQ = useQuery({ queryKey: qk.collectionRuns.all, queryFn: () => listRuns() });
  if (runsQ.isPending) return <LoadingView label="Loading collection status…" />;
  if (runsQ.isError) return <ErrorView error={runsQ.error} />;
  const latest = new Map<string, (typeof runsQ.data.items)[number]>();
  for (const run of runsQ.data.items) if (!latest.has(run.connector)) latest.set(run.connector, run);
  if (latest.size === 0) return <EmptyView label="No collection runs yet." />;
  return (
    <ul className="space-y-1">
      {[...latest.values()].map((r) => (
        <li key={r.id} className="flex justify-between gap-2" title={r.error_summary ?? undefined}>
          <span className="font-mono text-slate-200">{r.connector}</span>
          <span className={r.status === "failed" ? "text-red-400" : r.status === "success" ? "text-emerald-400" : "text-amber-400"}>
            {r.status} · {r.records_ingested} rec
          </span>
        </li>
      ))}
    </ul>
  );
}

function PendingEdgesBody() {
  const relQ = useQuery({
    queryKey: qk.relationships.list({ review_state: "pending", limit: 1 }),
    queryFn: () => listRelationships({ review_state: "pending", limit: 1 }),
  });
  if (relQ.isPending) return <LoadingView label="Loading pending relationships…" />;
  if (relQ.isError) return <ErrorView error={relQ.error} />;
  return (
    <div className="space-y-2">
      {relQ.data.total === 0 ? (
        <p className="text-slate-400">No pending relationships.</p>
      ) : (
        <p className="text-lg text-slate-100">{relQ.data.total} pending</p>
      )}
      <Link to="/relationships" className="text-sky-400 hover:text-sky-300">
        Review queue →
      </Link>
    </div>
  );
}

function RecentCampaignsBody() {
  const campsQ = useQuery({ queryKey: qk.campaigns.all, queryFn: () => listCampaigns(5) });
  if (campsQ.isPending) return <LoadingView label="Loading campaigns…" />;
  if (campsQ.isError) return <ErrorView error={campsQ.error} />;
  if (campsQ.data.items.length === 0) return <EmptyView label="No campaigns recorded yet." />;
  return (
    <ul className="space-y-1">
      {campsQ.data.items.map((c) => (
        <li key={c.id} className="flex justify-between gap-2">
          <span className="text-slate-200">{c.name}</span>
          <span className={c.is_active ? "text-emerald-400" : "text-slate-500"}>
            {c.is_active ? "active" : "closed"}
          </span>
        </li>
      ))}
    </ul>
  );
}

function TopActorsBody() {
  const topQ = useQuery({ queryKey: qk.topActors.all, queryFn: () => topActors(5) });
  if (topQ.isPending) return <LoadingView label="Loading top actors…" />;
  if (topQ.isError) return <ErrorView error={topQ.error} />;
  if (topQ.data.items.length === 0) {
    return <EmptyView label="No activity observations in the last 90 days." />;
  }
  return (
    <ol className="space-y-1">
      {topQ.data.items.map((a, i) => (
        <li key={a.actor_id} className="flex justify-between gap-2" title={a.rationale}>
          <span>
            <span className="mr-1 text-slate-500">{i + 1}.</span>
            <Link to={`/actors/${a.actor_id}`} className="text-sky-400 hover:text-sky-300">
              {a.name}
            </Link>
          </span>
          <span className="font-mono text-slate-200">{a.score}</span>
        </li>
      ))}
    </ol>
  );
}

const WIDGET_BODIES: Record<string, () => ReactNode> = {
  "collection-status": CollectionStatusBody,
  "pending-edges": PendingEdgesBody,
  "recent-campaigns": RecentCampaignsBody,
  "top-actors": TopActorsBody,
  // P9-05b: registered now so the standard tile path works the moment the server catalogue
  // (widget_definition) seeds the key — see the pinned-card note in DashboardPage below.
  "backup-status": BackupStatusWidget,
};

export function DashboardPage() {
  const qc = useQueryClient();
  const role = useSession((s) => s.principal?.role);
  const layoutQ = useQuery({ queryKey: qk.dashboardLayout.key, queryFn: getLayout });
  const widgetsQ = useQuery({ queryKey: qk.widgets.all, queryFn: listWidgets });
  const [picked, setPicked] = useState("");
  const [gridRef, gridWidth] = useMeasuredWidth();

  // Registry as THIS user may see it: admin-only keys are filtered out for non-admins (the
  // server catalogue has no role column — see ADMIN_ONLY_WIDGET_KEYS above).
  const registry = useMemo<WidgetDef[]>(
    () =>
      (widgetsQ.data?.items ?? []).filter(
        (w) => !(ADMIN_ONLY_WIDGET_KEYS.has(w.key) && role !== "admin"),
      ),
    [widgetsQ.data, role],
  );

  const tiles = useMemo<LayoutTile[]>(() => {
    if (layoutQ.data && layoutQ.data.layout.length > 0) return layoutQ.data.layout;
    return defaultTiles(registry);
  }, [layoutQ.data, registry]);

  const version = layoutQ.data?.version ?? 0;

  const putM = useMutation({
    mutationFn: (next: LayoutTile[]) => putLayout(next, version),
    onSuccess: (resp) => qc.setQueryData(qk.dashboardLayout.key, resp),
    onError: (err) => {
      // Stale write — another tab saved first. Refetch the truth; never clobber it.
      if (err instanceof ApiError && err.status === 409) {
        void qc.invalidateQueries({ queryKey: qk.dashboardLayout.key });
      }
    },
  });

  const persist = (next: LayoutTile[]) => putM.mutate(next);

  const removeWidget = (key: string) => persist(tiles.filter((t) => t.widget_key !== key));

  const addWidget = () => {
    const def = widgetsQ.data?.items.find((w) => w.key === picked);
    if (!def) return;
    const maxY = tiles.reduce((m, t) => Math.max(m, t.y + t.h), 0);
    persist([...tiles, { widget_key: def.key, x: 0, y: maxY, w: Math.min(def.default_w, GRID_COLS), h: def.default_h }]);
    setPicked("");
  };

  if (layoutQ.isPending || widgetsQ.isPending) return <LoadingView label="Loading dashboard…" />;
  if (layoutQ.isError) return <ErrorView error={layoutQ.error} />;
  if (widgetsQ.isError) return <ErrorView error={widgetsQ.error} />;

  const available = registry.filter((w) => !tiles.some((t) => t.widget_key === w.key));
  const titles = new Map(registry.map((w) => [w.key, w.title]));
  // P9-05b migration path: once the server catalogue serves backup-status, the standard tile
  // path takes over and this pinned card steps aside — no double render, no code change.
  const catalogueServesBackupStatus = (widgetsQ.data?.items ?? []).some(
    (w) => w.key === "backup-status",
  );

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-lg font-semibold text-slate-100">Dashboard</h2>
        <div className="flex items-center gap-2">
          <label htmlFor="add-widget" className="sr-only">
            Add widget
          </label>
          <select
            id="add-widget"
            aria-label="Add widget"
            value={picked}
            onChange={(e) => setPicked(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200"
          >
            <option value="">Add widget…</option>
            {available.map((w) => (
              <option key={w.key} value={w.key}>
                {w.title}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!picked || putM.isPending}
            onClick={addWidget}
            className="rounded bg-sky-600 px-3 py-1 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            Add
          </button>
        </div>
      </div>

      {putM.isError && (
        <p role="alert" className="text-red-400">
          {(putM.error as ApiError).message}
        </p>
      )}

      {/* P9-05b: admin-only backup-status widget (drill + off-host copy legs, both always
          surfaced). Frontend-registered until the server catalogue seeds the key (tracked
          follow-up — a widget_definition migration INSERT); it is NOT part of the persisted
          layout (the server would refuse the unknown key), so it renders as a pinned card
          rather than a grid tile. Role-gated here AND inside the widget (never fetched for
          non-admins; the endpoint 403s anyway). */}
      {role === "admin" && !catalogueServesBackupStatus && (
        <WidgetCard title="Backup Status">
          <BackupStatusWidget />
        </WidgetCard>
      )}

      <div ref={gridRef}>
        <GridLayout
          width={gridWidth}
          // react-grid-layout v2 moved cols/rowHeight into gridConfig — top-level props are
          // silently ignored at runtime (v1 habit; ROW_H=48 was never actually applied).
          gridConfig={{ cols: GRID_COLS, rowHeight: ROW_H }}
          layout={toRgl(tiles)}
          onDragStop={(layout) => persist(fromRgl(layout))}
          onResizeStop={(layout) => persist(fromRgl(layout))}
        >
          {tiles.map((t) => {
            const Body = WIDGET_BODIES[t.widget_key];
            return (
              <div key={t.widget_key}>
                <WidgetCard title={titles.get(t.widget_key) ?? t.widget_key} onRemove={() => removeWidget(t.widget_key)}>
                  {Body ? <Body /> : <EmptyView label="Unknown widget — reload to refresh the registry." />}
                </WidgetCard>
              </div>
            );
          })}
        </GridLayout>
      </div>
    </section>
  );
}
