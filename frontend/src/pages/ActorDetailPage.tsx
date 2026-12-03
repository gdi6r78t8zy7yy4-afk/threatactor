/**
 * Actor workspace (P5-06): tabbed detail — Overview / Techniques / Relationships /
 * Assessments / Attribution. The Relationships tab renders the P5-01 graph feed on an
 * @xyflow/react canvas: "showing N of M" truncation banner computed from degree_total,
 * per-node expand affordances that re-fetch deeper graphs and merge them, confidence-tier
 * edge colours with pending edges dashed + surfaced for review. Panels mount lazily so each
 * tab's feed is only fetched when an analyst actually looks at it.
 */

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import {
  createAssessment, getActor, listAssessments, type ActorDetail, type AssessmentRow,
} from "../api/actors";
import { expandEntityGraph, getActorGraph } from "../api/graph";
import { listAttributionStatements } from "../api/attribution";
import { reviewRelationship } from "../api/relationships";
import {
  getAttackMatrix, listTechniqueMappings, type TechniqueMappingRow,
} from "../api/techniques";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";
import {
  buildFlowGraph, hiddenNeighbourCount, mergeGraphs, type GraphPayload,
} from "../features/actorGraph";

const TABS = ["Overview", "Techniques", "Relationships", "Assessments", "Attribution"] as const;
type Tab = (typeof TABS)[number];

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

function OverviewPanel({ actor }: { actor: ActorDetail }) {
  return (
    <section aria-label="overview" className="space-y-2">
      {actor.description && <p className="text-slate-400">{actor.description}</p>}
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
  );
}

const CHANNEL_STYLE: Record<string, string> = {
  // Colour supports the label but never replaces it — channels are always spelled out.
  observed: "bg-emerald-950 text-emerald-400",
  inferred: "bg-violet-950 text-violet-400",
};

function MappingDetail({ mappings }: { mappings: TechniqueMappingRow[] }) {
  return (
    <section aria-label="mapping details" className="space-y-2">
      <h3 className="text-sm font-semibold text-slate-200">Mapping details</h3>
      {mappings.map((m) => (
        <div key={m.id} className="rounded border border-slate-800 bg-slate-900 p-2 text-sm">
          <p className="text-slate-100">
            <span className="font-mono text-xs text-slate-500">{m.technique_id}</span>{" "}
            {m.technique_name} · tactic {m.tactic}
          </p>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
            {/* basis is stated in words — the matrix colour channel is provenance, not confidence */}
            <span className="rounded bg-slate-800 px-1.5 py-0.5">{m.inference_basis}</span>
            {m.stale && (
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-amber-400">stale</span>
            )}
            <span>evidence: {m.evidence_ids.length}</span>
            <span>
              seen: {m.first_seen ? new Date(m.first_seen).toLocaleDateString() : "—"} →{" "}
              {m.last_seen ? new Date(m.last_seen).toLocaleDateString() : "—"}
            </span>
          </p>
        </div>
      ))}
    </section>
  );
}

function TechniquesPanel({ actorId }: { actorId: string }) {
  const [view, setView] = useState<"list" | "matrix">("list");
  const [selected, setSelected] = useState<string | null>(null);

  const mappingsQ = useQuery({
    queryKey: qk.actor.mappings(actorId),
    queryFn: () => listTechniqueMappings(actorId),
  });
  const matrixQ = useQuery({
    queryKey: qk.actor.matrix(actorId),
    queryFn: () => getAttackMatrix(actorId),
    enabled: view === "matrix", // lazy — only fetched once the analyst opens the matrix
  });

  if (mappingsQ.isPending) return <LoadingView label="Loading technique mappings…" />;
  if (mappingsQ.isError) return <ErrorView error={mappingsQ.error} />;

  const toggle = (
    <button
      type="button"
      onClick={() => setView(view === "list" ? "matrix" : "list")}
      aria-label={view === "list" ? "Show matrix" : "Show list"}
      className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
    >
      {view === "list" ? "Show matrix" : "Show list"}
    </button>
  );

  if (view === "matrix") {
    if (matrixQ.isPending) return <LoadingView label="Loading ATT&CK matrix…" />;
    if (matrixQ.isError) return <ErrorView error={matrixQ.error} />;
    const tactics = matrixQ.data.tactics;

    return (
      <section aria-label="techniques" className="space-y-3">
        {toggle}
        {tactics.length === 0 ? (
          <EmptyView label="No technique mappings in the matrix yet." />
        ) : (
          <div role="region" aria-label="Attack matrix (ATT&CK)" className="flex gap-3 overflow-x-auto pb-2">
            {tactics.map((t) => (
              <div key={t.tactic} className="w-56 shrink-0 space-y-1.5">
                <h3 className="text-xs font-semibold uppercase text-slate-400">{t.tactic}</h3>
                {t.techniques.map((cell) => (
                  <button
                    key={cell.technique_id}
                    type="button"
                    aria-label={`${cell.technique_name} — ${cell.mapping_count} mappings`}
                    onClick={() => setSelected(cell.technique_id)}
                    className={`w-full rounded border p-2 text-left text-xs hover:border-sky-600 ${
                      selected === cell.technique_id
                        ? "border-sky-500 bg-slate-800"
                        : "border-slate-800 bg-slate-900"
                    }`}
                  >
                    <span className="block font-mono text-[10px] text-slate-500">
                      {cell.technique_id}
                      {cell.deprecated ? " · deprecated" : ""}
                    </span>
                    <span className="block text-slate-100">{cell.technique_name}</span>
                    <span className="mt-1 flex gap-1">
                      {/* two-channel encoding: provenance words, never confidence tiers */}
                      {cell.channels.map((ch) => (
                        <span key={ch} className={`rounded px-1.5 py-0.5 ${CHANNEL_STYLE[ch]}`}>
                          {ch}
                        </span>
                      ))}
                    </span>
                  </button>
                ))}
              </div>
            ))}
          </div>
        )}
        {selected && (
          <MappingDetail
            mappings={mappingsQ.data.items.filter((m) => m.technique_id === selected)}
          />
        )}
      </section>
    );
  }

  if (mappingsQ.data.items.length === 0) return <EmptyView label="No technique mappings yet." />;
  return (
    <section aria-label="techniques" className="space-y-1">
      {toggle}
      {mappingsQ.data.items.map((m) => (
        <div key={m.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-900 p-2 text-sm">
          <span>
            <span className="font-mono text-xs text-slate-500">{m.technique_id}</span>{" "}
            <span className="text-slate-100">{m.technique_name}</span>{" "}
            <span className="text-xs text-slate-400">({m.tactic})</span>
          </span>
          <span className="flex items-center gap-2">
            {m.stale && (
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-xs text-amber-400">stale</span>
            )}
            {/* two-channel discipline: basis is stated, never implied by colour alone */}
            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-300">
              {m.inference_basis}
            </span>
          </span>
        </div>
      ))}
    </section>
  );
}

function RelationshipsPanel({ actorId }: { actorId: string }) {
  const qc = useQueryClient();
  const role = useSession((s) => s.principal?.role);
  const canReview = role === "analyst" || role === "admin";

  const graphQ = useQuery({
    queryKey: qk.actor.graph(actorId, 2),
    queryFn: () => getActorGraph(actorId),
  });
  // Expansions merge onto the base payload; cleared whenever the base refetches.
  const [extras, setExtras] = useState<GraphPayload[]>([]);

  const merged = useMemo(
    () => (graphQ.data ? extras.reduce(mergeGraphs, graphQ.data) : null),
    [graphQ.data, extras],
  );

  const expandM = useMutation({
    mutationFn: ({ type, id }: { type: "threat_actor" | "campaign"; id: string }) =>
      expandEntityGraph(type, id),
    onSuccess: (payload) => setExtras((x) => [...x, payload]),
  });

  const reviewM = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "accept" | "reject" }) =>
      reviewRelationship(id, decision),
    onSuccess: () => {
      setExtras([]);
      void qc.invalidateQueries({ queryKey: qk.actor.graph(actorId, 2) });
      void qc.invalidateQueries({ queryKey: qk.relationships.all });
    },
  });

  if (graphQ.isPending) return <LoadingView label="Loading relationship graph…" />;
  if (graphQ.isError || !merged) return <ErrorView error={graphQ.error ?? new Error("no graph")} />;

  const flow = buildFlowGraph(merged);
  const hidden = hiddenNeighbourCount(merged);
  const truncatedNodes = merged.nodes.filter((n) => n.truncated);
  const labels = new Map(merged.nodes.map((n) => [n.id, n.label]));
  const pendingEdges = merged.edges.filter((e) => e.review_state === "pending");

  return (
    <section aria-label="relationships" className="space-y-3">
      {truncatedNodes.length > 0 && (
        <p role="status" aria-label="Truncated view" className="text-sm text-amber-400">
          Showing {merged.nodes.length} of {merged.nodes.length + hidden} — some neighbourhoods
          are capped. Expand a truncated node to reveal more.
        </p>
      )}
      {expandM.isError && (
        <p role="alert" className="text-sm text-red-400">
          Expansion failed — the graph is unchanged. Try again.
        </p>
      )}

      <div style={{ height: 420 }} className="rounded border border-slate-800 bg-slate-950">
        <ReactFlow
          nodes={flow.nodes as unknown as Node[]}
          edges={flow.edges as unknown as Edge[]}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          proOptions={{ hideAttribution: true }}
        />
      </div>

      {truncatedNodes.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {truncatedNodes.map((n) => (
            <button
              key={n.id}
              type="button"
              aria-label={`Expand ${n.label}`}
              disabled={expandM.isPending}
              onClick={() => expandM.mutate({ type: n.type as "threat_actor" | "campaign", id: n.id })}
              className="rounded border border-amber-700 bg-amber-950 px-2 py-1 text-xs text-amber-300 hover:bg-amber-900 disabled:opacity-50"
            >
              + {n.label}
            </button>
          ))}
        </div>
      )}

      <section aria-label="Pending review" className="space-y-1">
        <h3 className="text-sm font-semibold text-slate-200">Pending review</h3>
        {pendingEdges.length === 0 ? (
          <p className="text-sm text-slate-400">No pending edges in view.</p>
        ) : (
          <ul className="space-y-1">
            {pendingEdges.map((e) => (
              <li
                key={e.id}
                className="flex items-center justify-between rounded border border-dashed border-amber-800 bg-slate-900 p-2 text-sm"
              >
                <span>
                  <span className="text-slate-100">{labels.get(e.src_id) ?? e.src_id.slice(0, 8)}</span>
                  {" —"} <span className="font-mono text-xs text-slate-400">{e.edge_type}</span>{" "}
                  {labels.get(e.dst_id) ?? e.dst_id.slice(0, 8)}
                </span>
                {canReview && (
                  <span className="space-x-2">
                    <button
                      type="button"
                      disabled={reviewM.isPending}
                      onClick={() => reviewM.mutate({ id: e.id, decision: "accept" })}
                      className="rounded bg-emerald-700 px-2 py-0.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
                    >
                      Accept
                    </button>
                    <button
                      type="button"
                      disabled={reviewM.isPending}
                      onClick={() => reviewM.mutate({ id: e.id, decision: "reject" })}
                      className="rounded bg-red-700 px-2 py-0.5 text-xs font-medium text-white hover:bg-red-600 disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </section>
  );
}

function AssessmentsPanel({ actorId }: { actorId: string }) {
  const role = useSession((s) => s.principal?.role);
  const canWrite = role === "analyst" || role === "admin";
  const [adding, setAdding] = useState(false);

  const assessments = useQuery({
    queryKey: qk.actor.assessments(actorId, false), // current heads; history toggle lands with P3 search UI
    queryFn: () => listAssessments(actorId),
  });

  return (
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
  );
}

function AttributionPanel({ actorId }: { actorId: string }) {
  const q = useQuery({
    queryKey: qk.attribution.list(actorId),
    queryFn: () => listAttributionStatements(actorId),
  });
  if (q.isPending) return <LoadingView label="Loading attribution statements…" />;
  if (q.isError) return <ErrorView error={q.error} />;
  if (q.data.items.length === 0) return <EmptyView label="No attribution statements yet." />;
  return (
    <section aria-label="attribution" className="space-y-2">
      {q.data.items.map((s) => (
        <div key={s.id} className="rounded border border-slate-800 bg-slate-900 p-3 text-sm">
          <p className="font-medium text-slate-100">{s.question}</p>
          <p className="mt-1 text-xs text-slate-500">
            level: {s.level} ·{" "}
            {new Date(s.created_at).toLocaleDateString()} {/* attribution is a statement, never auto-derived */}
          </p>
        </div>
      ))}
    </section>
  );
}

export function ActorDetailPage() {
  const { actorId = "" } = useParams();
  const [tab, setTab] = useState<Tab>("Overview");

  const detail = useQuery({
    queryKey: qk.actor.detail(actorId),
    queryFn: () => getActor(actorId),
  });

  if (detail.isPending) return <LoadingView label="Loading actor…" />;
  if (detail.error) return <ErrorView error={detail.error} />;
  const actor = detail.data;

  return (
    <div className="space-y-4">
      <h2 className="text-xl font-semibold">{actor.name}</h2>

      <div role="tablist" aria-label="actor workspace" className="flex gap-1 border-b border-slate-800">
        {TABS.map((t) => (
          <button
            key={t}
            type="button"
            role="tab"
            aria-selected={t === tab}
            onClick={() => setTab(t)}
            className={`rounded-t px-3 py-1.5 text-sm ${
              t === tab
                ? "border-b-2 border-sky-400 font-semibold text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === "Overview" && <OverviewPanel actor={actor} />}
      {tab === "Techniques" && <TechniquesPanel key={actorId} actorId={actorId} />}
      {tab === "Relationships" && <RelationshipsPanel key={actorId} actorId={actorId} />}
      {tab === "Assessments" && <AssessmentsPanel key={actorId} actorId={actorId} />}
      {tab === "Attribution" && <AttributionPanel key={actorId} actorId={actorId} />}
    </div>
  );
}
