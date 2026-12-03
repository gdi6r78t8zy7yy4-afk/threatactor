import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { listRuns, listSources, triggerRun } from "../api/runs";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";

/** Status → shared severity tokens; legend-free because the word is always shown too. */
const STATUS_CLASS: Record<string, string> = {
  queued: "text-slate-400",
  running: "text-sky-400",
  success: "text-emerald-400",
  partial: "text-amber-400",
  failed: "text-red-400",
};

function TriggerControls({ connectors }: { connectors: string[] }) {
  const qc = useQueryClient();
  const mutation = useMutation({
    mutationFn: (name: string) => triggerRun(name),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.collectionRuns.all }),
  });

  return (
    <section aria-label="manual collection" className="flex flex-wrap gap-2">
      {connectors.map((name) => (
        <button
          key={name}
          type="button"
          disabled={mutation.isPending}
          onClick={() => mutation.mutate(name)}
          className="rounded border border-slate-700 px-3 py-1 text-sm hover:bg-slate-800 disabled:opacity-50"
        >
          Run {name}
        </button>
      ))}
      {mutation.isError && (
        <p role="alert" className="w-full text-sm text-red-400">
          {(mutation.error as Error).message}
        </p>
      )}
    </section>
  );
}

export function RunsPage() {
  const role = useSession((s) => s.principal?.role);
  const runsQ = useQuery({ queryKey: qk.collectionRuns.all, queryFn: () => listRuns() });
  const sourcesQ = useQuery({ queryKey: qk.sources.all, queryFn: listSources });

  if (runsQ.isLoading) return <LoadingView label="Loading collection runs…" />;
  if (runsQ.isError) {
    return (
      <div className="space-y-2">
        <ErrorView error={runsQ.error} />
        <button
          type="button"
          onClick={() => void runsQ.refetch()}
          className="rounded border border-slate-700 px-3 py-1 text-sm hover:bg-slate-800"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!runsQ.data) return <LoadingView label="Loading collection runs…" />;
  const { items, connectors } = runsQ.data;

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold">Ingestion health</h2>

      {/* Role-aware: only admins may start collection (server enforces the same). */}
      {role === "admin" && <TriggerControls connectors={connectors} />}

      {items.length === 0 ? (
        <EmptyView label="No collection runs recorded yet — connectors have not run." />
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-slate-400">
            <tr>
              <th className="py-1 pr-4">Connector</th>
              <th className="py-1 pr-4">Status</th>
              <th className="py-1 pr-4">Records</th>
              <th className="py-1 pr-4">Started</th>
              <th className="py-1">Error summary</th>
            </tr>
          </thead>
          <tbody>
            {items.map((run) => (
              <tr key={run.id} className="border-t border-slate-800">
                <td className="py-1 pr-4">{run.connector}</td>
                <td className={`py-1 pr-4 ${STATUS_CLASS[run.status] ?? "text-slate-300"}`}>
                  {run.status}
                </td>
                <td className="py-1 pr-4">{run.records_ingested}</td>
                <td className="py-1 pr-4">{new Date(run.started_at).toLocaleString()}</td>
                <td className="py-1 text-red-300">
                  {run.status === "failed" || run.status === "partial" ? (run.error_summary ?? "") : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {/* Source reliability surfaces wherever ingested records are judged (rule 4). */}
      <section aria-label="source reliability" className="space-y-1">
        <h3 className="text-sm font-semibold text-slate-400">Source reliability</h3>
        {sourcesQ.isLoading ? (
          <LoadingView label="Loading sources…" />
        ) : sourcesQ.isError ? (
          <ErrorView error={sourcesQ.error} />
        ) : !sourcesQ.data || sourcesQ.data.items.length === 0 ? (
          <EmptyView label="No sources recorded yet." />
        ) : (
          <ul className="space-y-1 text-sm">
            {sourcesQ.data.items.map((s) => (
              <li key={s.id}>
                <span className="font-medium">{s.publisher}</span>{" "}
                <span className="text-slate-400">
                  ({s.kind}) — Reliability {s.reliability ?? "unknown"}
                  {s.credibility ? ` / Credibility ${s.credibility}` : ""}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
