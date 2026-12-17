/**
 * Backup-status widget (P9-05b) — admin-only ops surfacing of BOTH backup legs from
 * GET /api/v1/ops/backup-status (delivered + verified by P9-05): the scheduled capture+drill
 * leg and the off-host replication leg, each independently readable. This is the dashboard-side
 * UI surface of the ADR-028 d4 manual-check monitoring posture: the daily-check operator reads
 * this instead of hand-cat-ing last-drill-status.json / last-copy-status.json. A stale/failed
 * COPY leg while DRILL stays ok is the sole signal that the off-host leg silently died — the
 * two legs are never collapsed into one summary (PM hard requirement).
 *
 * State treatments follow the RunsPage STATUS_CLASS convention — shared severity token classes,
 * legend-free because the state WORD is always shown next to the colour:
 *   ok          → emerald (healthy)
 *   failed      → red     (attention)
 *   stale       → amber   (attention)
 *   not-running → slate   (NEUTRAL: the opt-in profile never ran — healthy-by-posture on a dev
 *                          stack; NEVER an error, the endpoint answers 200)
 *
 * Async states: loading (LoadingView) · error (ErrorView + Retry — the RunsPage pattern). There
 * is no separate empty state: the endpoint always returns both legs, and the "nothing configured
 * here" case IS the not-running treatment above (its detail explains the absent profile).
 *
 * Role gating (defence in depth): DashboardPage only mounts this widget for admins AND the query
 * is disabled for non-admins — a non-admin must never see it and never fire the request. The
 * endpoint 403s anyway (server-side enforcement is the authority; this gate keeps the request
 * from ever being attempted).
 *
 * Refresh design (pinned by tests/backupStatusQuery.test.ts; rationale in
 * ./backupStatusRefresh.ts): 60s staleTime + 60s refetchInterval.
 */

import { useQuery } from "@tanstack/react-query";

import { getBackupStatus, type BackupLegState, type BackupLegStatus } from "../api/ops";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { ErrorView, LoadingView } from "../components/StateViews";
import { BACKUP_STATUS_REFRESH } from "./backupStatusRefresh";

/** State → shared severity tokens (same palette as the RunsPage STATUS_CLASS map). */
const LEG_STATE_CLASS: Record<BackupLegState, string> = {
  ok: "text-emerald-400",
  failed: "text-red-400",
  stale: "text-amber-400",
  "not-running": "text-slate-400",
};

/** The two independent legs, in display order — wire keys of BackupStatusResponse. */
const LEG_META: ReadonlyArray<{ key: "drill" | "copy"; label: string }> = [
  { key: "drill", label: "Drill" },
  { key: "copy", label: "Off-host copy" },
];

function LegRow({ legKey, label, leg }: { legKey: "drill" | "copy"; label: string; leg: BackupLegStatus }) {
  return (
    <li data-leg={legKey} className="space-y-0.5 rounded border border-slate-800 bg-slate-950/60 px-2 py-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <span className="font-medium text-slate-200">{label}</span>
        <span className={`font-semibold ${LEG_STATE_CLASS[leg.state]}`}>{leg.state}</span>
      </div>
      <p className="text-xs text-slate-400">
        {leg.ts ? `last run: ${new Date(leg.ts).toLocaleString()}` : "last run: —"}
      </p>
      {/* Producer-authored detail — verbatim text node; React escapes it (XSS-safe). */}
      {leg.detail && <p className="break-words text-xs text-slate-400">{leg.detail}</p>}
    </li>
  );
}

export function BackupStatusWidget() {
  const role = useSession((s) => s.principal?.role);
  const backupQ = useQuery({
    queryKey: qk.ops.backupStatus,
    queryFn: getBackupStatus,
    enabled: role === "admin",
    staleTime: BACKUP_STATUS_REFRESH.staleTime,
    refetchInterval: BACKUP_STATUS_REFRESH.refetchInterval,
  });

  // Defence in depth: the page gates visibility, but the widget must never fetch or render for
  // a non-admin even if it were mounted elsewhere (the endpoint 403s regardless).
  if (role !== "admin") return null;
  if (backupQ.isPending) return <LoadingView label="Loading backup status…" />;
  if (backupQ.isError) {
    return (
      <div className="space-y-2">
        <ErrorView error={backupQ.error} />
        <button
          type="button"
          onClick={() => void backupQ.refetch()}
          className="rounded border border-slate-700 px-3 py-1 text-sm hover:bg-slate-800"
        >
          Retry
        </button>
      </div>
    );
  }

  const data = backupQ.data;
  return (
    <div className="space-y-2">
      <ul aria-label="backup legs" className="space-y-1.5">
        {LEG_META.map(({ key, label }) => (
          <LegRow key={key} legKey={key} label={label} leg={data[key]} />
        ))}
      </ul>
      <p className="text-xs text-slate-500">
        status generated {new Date(data.generated_at).toLocaleString()}
      </p>
    </div>
  );
}