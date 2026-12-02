import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { createAssessment, getActor, listAssessments, type AssessmentRow } from "../api/actors";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";

function NewAssessmentForm({ actorId }: { actorId: string }) {
  const qc = useQueryClient();
  const [statement, setStatement] = useState("");
  const [rationale, setRationale] = useState("");
  const [confidence, setConfidence] = useState("probable");
  const mutation = useMutation({
    mutationFn: () => createAssessment(actorId, { statement, rationale, confidence }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["actor", actorId] });
      setStatement("");
      setRationale("");
    },
  });

  return (
    <form
      className="space-y-2 rounded border border-slate-800 bg-slate-900 p-3"
      onSubmit={(e) => {
        e.preventDefault();
        mutation.mutate();
      }}
    >
      <label className="block text-sm">
        Statement
        <input
          value={statement}
          onChange={(e) => setStatement(e.target.value)}
          className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1"
          required
        />
      </label>
      <label className="block text-sm">
        Rationale
        <textarea
          value={rationale}
          onChange={(e) => setRationale(e.target.value)}
          className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1"
          required
        />
      </label>
      <label className="block text-sm">
        Confidence
        <select
          value={confidence}
          onChange={(e) => setConfidence(e.target.value)}
          className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1"
        >
          {["confirmed", "almost_certain", "highly_likely", "probable", "possibly", "unlikely"].map(
            (c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ),
          )}
        </select>
      </label>
      {mutation.isError && (
        <p role="alert" className="text-red-400">
          {(mutation.error as Error).message}
        </p>
      )}
      <button type="submit" className="rounded bg-sky-600 px-3 py-1 hover:bg-sky-500">
        Save
      </button>
    </form>
  );
}

function AssessmentItem({ a }: { a: AssessmentRow }) {
  return (
    <li className="rounded border border-slate-800 bg-slate-900 p-3">
      <p className="font-medium text-slate-100">{a.statement}</p>
      <p className="text-sm text-slate-400">{a.rationale}</p>
      <p className="mt-1 text-xs text-slate-500">
        confidence: {a.confidence} · by {a.author_email ?? a.assessor_type} ·{" "}
        {new Date(a.created_at).toLocaleDateString()}
      </p>
      {a.evidence.length > 0 && (
        <ul className="mt-2 space-y-1">
          {a.evidence.map((e) => (
            <li key={e.id} className="text-xs text-slate-400">
              [{e.tlp_marking}] {e.summary} {/* TLP preserved verbatim from the source */}
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

export function ActorDetailPage() {
  const { actorId = "" } = useParams();
  const role = useSession((s) => s.principal?.role);
  const canWrite = role === "analyst" || role === "admin";
  const [adding, setAdding] = useState(false);

  const detail = useQuery({
    queryKey: qk.actor.detail(actorId),
    queryFn: () => getActor(actorId),
  });
  const assessments = useQuery({
    queryKey: qk.actor.assessments(actorId, false), // current heads; history toggle lands with P3 search UI
    queryFn: () => listAssessments(actorId),
  });

  if (detail.isPending) return <LoadingView label="Loading actor…" />;
  if (detail.error) return <ErrorView error={detail.error} />;
  const actor = detail.data;

  return (
    <div className="space-y-6">
      <h2 className="text-xl font-semibold">{actor.name}</h2>
      {actor.description && <p className="text-slate-400">{actor.description}</p>}

      <section aria-label="aliases" className="space-y-2">
        <h3 className="text-lg font-semibold">Aliases</h3>
        {actor.aliases.length === 0 ? (
          <EmptyView label="No aliases recorded." />
        ) : (
          <ul className="space-y-1">
            {actor.aliases.map((al) => (
              <li key={al.id} className="rounded border border-slate-800 bg-slate-900 p-2 text-sm">
                <span className="font-medium text-slate-100">{al.alias}</span>{" "}
                {/* provenance travels with every alias (rule 4) */}
                <span className="text-xs text-slate-500">
                  — {al.source_name}, collected {new Date(al.collected_at).toLocaleDateString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-label="assessments" className="space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-lg font-semibold">Assessments</h3>
          {canWrite && !adding && (
            <button
              type="button"
              onClick={() => setAdding(true)}
              className="rounded bg-sky-600 px-3 py-1 hover:bg-sky-500"
            >
              New assessment
            </button>
          )}
        </div>
        {adding && <NewAssessmentForm actorId={actorId} />}
        {assessments.isPending && <LoadingView label="Loading assessments…" />}
        {assessments.error && <ErrorView error={assessments.error} />}
        {assessments.data && assessments.data.items.length === 0 && (
          <EmptyView label="No assessments yet." />
        )}
        {assessments.data && assessments.data.items.length > 0 && (
          <ul className="space-y-2">
            {assessments.data.items.map((a) => (
              <AssessmentItem key={a.id} a={a} />
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
