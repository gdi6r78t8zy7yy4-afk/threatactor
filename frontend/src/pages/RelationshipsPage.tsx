/**
 * Relationship review queue (P5-05) — the dashboard pending-edges widget links here.
 * Defaults to the pending filter; accept/reject are rendered for writers only and POST the
 * server-side review endpoint, which owns the state machine (audit + graph visibility).
 */

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { listRelationships, reviewRelationship, type RelationshipRow } from "../api/relationships";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";

const short = (id: string) => id.slice(0, 8);

function entityLabel(r: RelationshipRow, side: "src" | "dst"): string {
  // No cross-entity label join exists on this read yet — type + short id is honest and stable.
  return `${r[`${side}_type`]} #${short(r[`${side}_id`])}`;
}

export function RelationshipsPage() {
  const role = useSession((s) => s.principal?.role);
  const canReview = role === "analyst" || role === "admin";
  const qc = useQueryClient();
  const [reviewState, setReviewState] = useState("pending");

  const listQ = useQuery({
    queryKey: qk.relationships.list({ review_state: reviewState }),
    queryFn: () => listRelationships({ review_state: reviewState, limit: 100 }),
  });

  const reviewM = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "accept" | "reject" }) =>
      reviewRelationship(id, decision),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.relationships.all }),
  });

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-lg font-semibold text-slate-100">Relationship Review</h2>
        <label htmlFor="review-state" className="sr-only">
          Review state
        </label>
        <select
          id="review-state"
          aria-label="Review state"
          value={reviewState}
          onChange={(e) => setReviewState(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200"
        >
          <option value="pending">Pending</option>
          <option value="accepted">Accepted</option>
          <option value="rejected">Rejected</option>
          <option value="suppressed">Suppressed</option>
        </select>
      </div>

      {reviewM.isError && (
        <p role="alert" className="text-red-400">
          Review failed — the edge is unchanged. Retry or refresh the queue.
        </p>
      )}

      {listQ.isPending && <LoadingView label="Loading relationships…" />}
      {listQ.isError && <ErrorView error={listQ.error} />}
      {listQ.data && listQ.data.items.length === 0 && (
        <EmptyView
          label={reviewState === "pending" ? "No pending relationships." : "No relationships found."}
        />
      )}

      {listQ.data && listQ.data.items.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead className="text-xs uppercase text-slate-500">
            <tr>
              <th className="py-1 pr-3">Edge</th>
              <th className="py-1 pr-3">From → To</th>
              <th className="py-1 pr-3">Confidence</th>
              <th className="py-1 pr-3">Created by</th>
              {canReview && <th className="py-1">Actions</th>}
            </tr>
          </thead>
          <tbody className="text-slate-300">
            {listQ.data.items.map((r) => (
              <tr key={r.id} className="border-t border-slate-800">
                <td className="py-1.5 pr-3 font-mono text-slate-200">{r.edge_type}</td>
                <td className="py-1.5 pr-3">
                  {entityLabel(r, "src")} → {entityLabel(r, "dst")}
                </td>
                <td className="py-1.5 pr-3">{r.confidence}</td>
                <td className="py-1.5 pr-3 font-mono text-xs" title={r.rationale ?? undefined}>
                  {r.created_by}
                </td>
                {canReview && (
                  <td className="py-1.5 space-x-2">
                    <button
                      type="button"
                      disabled={reviewM.isPending}
                      onClick={() => reviewM.mutate({ id: r.id, decision: "accept" })}
                      className="rounded bg-emerald-700 px-2 py-0.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
                    >
                      Accept
                    </button>
                    <button
                      type="button"
                      disabled={reviewM.isPending}
                      onClick={() => reviewM.mutate({ id: r.id, decision: "reject" })}
                      className="rounded bg-red-700 px-2 py-0.5 text-xs font-medium text-white hover:bg-red-600 disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
