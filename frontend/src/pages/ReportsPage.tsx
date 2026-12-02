/**
 * Report list + builder (P6-06). List carries type/status filters wired to the API; every row
 * shows its TLP marking verbatim — handling caveats travel with the data, never beside it.
 * The builder's TLP selector is capped at the current user's clearance display: analysts must
 * not accidentally draft above what they can read (server remains the authority).
 */

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiJson } from "../api/client";
import { qk } from "../api/queryKeys";
import {
  createReport, listReports, publishReport,
  type ReportCreateBody, type SectionKind, type TlpMarking,
} from "../api/reports";

const TLP_RANK: Record<TlpMarking, number> = { CLEAR: 0, GREEN: 1, AMBER: 2, RED: 3 };
const TLPS: TlpMarking[] = ["CLEAR", "GREEN", "AMBER", "RED"];
const KINDS: { value: SectionKind; label: string }[] = [
  { value: "fact", label: "Fact" },
  { value: "claim", label: "Claim (unverified source)" },
  { value: "assessment", label: "Assessment" },
  { value: "hypothesis", label: "Hypothesis" },
];

interface DraftRef { entity_type: string; entity_id: string; label: string | null }
interface DraftSection { heading: string; kind: SectionKind; text: string; refs: DraftRef[] }

const emptySection = (): DraftSection => ({
  heading: "Summary", kind: "assessment", text: "",
  refs: [{ entity_type: "threat_actor", entity_id: "", label: null }],
});

function Builder({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const me = useQuery({
    queryKey: qk.auth.me,
    queryFn: () => apiJson<{ clearance_tlp: string }>("/api/v1/auth/me"),
  });

  const [title, setTitle] = useState("");
  const [reportType, setReportType] = useState("operational");
  const [tlp, setTlp] = useState<TlpMarking>("CLEAR");
  const [sections, setSections] = useState<DraftSection[]>([emptySection()]);

  const create = useMutation({
    mutationFn: () => {
      const body: ReportCreateBody = {
        title, report_type: reportType as ReportCreateBody["report_type"], tlp,
        sections: sections.map((s) => ({
          heading: s.heading, kind: s.kind, text: s.text,
          references: s.refs
            .filter((r) => r.entity_id.trim() !== "")
            .map((r) => ({ entity_type: r.entity_type, entity_id: r.entity_id.trim() })),
        })),
      };
      return createReport(body);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.reports.all });
      onClose();
    },
  });

  const resolve = useMutation({
    mutationFn: async (id: string) => {
      const actor = await apiJson<{ name: string }>(`/api/v1/actors/${encodeURIComponent(id)}`);
      return actor.name;
    },
    onSuccess: (label) => {
      setSections((prev) => prev.map((s, si) => si !== 0 ? s : {
        ...s, refs: s.refs.map((r) => r.entity_id.trim() === "" ? r : { ...r, label }),
      }));
    },
  });

  const clearance = me.data?.clearance_tlp ?? "CLEAR";

  return (
    <section className="mt-4 rounded border border-slate-700 bg-slate-900 p-4" aria-label="Report builder">
      <h2 className="mb-3 text-lg font-semibold">New report</h2>
      {create.isError && <p role="alert" className="text-red-400">{(create.error as Error).message}</p>}

      <label htmlFor="rp-title" className="block text-sm">Title</label>
      <input id="rp-title" value={title} onChange={(e) => setTitle(e.target.value)}
        className="mb-3 w-full rounded border border-slate-600 bg-slate-800 p-2" />

      <div className="mb-3 flex gap-4">
        <div>
          <label htmlFor="rp-type" className="block text-sm">Report type</label>
          <select id="rp-type" value={reportType} onChange={(e) => setReportType(e.target.value)}
            className="rounded border border-slate-600 bg-slate-800 p-2">
            <option value="strategic">Strategic</option>
            <option value="operational">Operational</option>
            <option value="tactical">Tactical</option>
          </select>
        </div>
        <div>
          <label htmlFor="rp-tlp" className="block text-sm">TLP marking</label>
          <select id="rp-tlp" value={tlp} onChange={(e) => setTlp(e.target.value as TlpMarking)}
            className="rounded border border-slate-600 bg-slate-800 p-2">
            {TLPS.map((t) => (
              <option key={t} value={t} disabled={TLP_RANK[t] > (TLP_RANK[clearance as TlpMarking] ?? 0)}>
                {t}
              </option>
            ))}
          </select>
        </div>
      </div>

      {sections.map((s, i) => (
        <div key={i} className="mb-3 rounded border border-slate-700 p-3">
          <label htmlFor={`rp-h-${i}`} className="block text-sm">Section heading</label>
          <input id={`rp-h-${i}`} defaultValue={s.heading}
            onChange={(e) => setSections((p) => p.map((x, xi) => xi === i ? { ...x, heading: e.target.value } : x))}
            className="mb-2 w-full rounded border border-slate-600 bg-slate-800 p-2" />

          <label htmlFor={`rp-k-${i}`} className="block text-sm">Section kind</label>
          <select id={`rp-k-${i}`} value={s.kind}
            onChange={(e) => setSections((p) => p.map((x, xi) => xi === i ? { ...x, kind: e.target.value as SectionKind } : x))}
            className="mb-2 rounded border border-slate-600 bg-slate-800 p-2">
            {KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>

          <label htmlFor={`rp-t-${i}`} className="block text-sm">Section text</label>
          <textarea id={`rp-t-${i}`} rows={3} value={s.text}
            onChange={(e) => setSections((p) => p.map((x, xi) => xi === i ? { ...x, text: e.target.value } : x))}
            className="mb-2 w-full rounded border border-slate-600 bg-slate-800 p-2" />

          {s.refs.map((r, ri) => (
            <div key={ri} className="flex flex-wrap items-center gap-2">
              <label htmlFor={`rp-re-${i}`} className="text-sm">Reference entity type</label>
              <select id={`rp-re-${i}`} value={r.entity_type}
                onChange={(e) => setSections((p) => p.map((x, xi) => xi !== i ? x : {
                  ...x, refs: x.refs.map((rr, rri) => rri !== ri ? rr : { ...rr, entity_type: e.target.value }),
                }))}
                className="rounded border border-slate-600 bg-slate-800 p-1">
                <option value="threat_actor">Threat actor</option>
                <option value="campaign">Campaign</option>
                <option value="evidence">Evidence</option>
                <option value="assessment">Assessment</option>
                <option value="relationship">Relationship</option>
              </select>

              <label htmlFor={`rp-ri-${i}`} className="text-sm">Reference entity id</label>
              <input id={`rp-ri-${i}`} value={r.entity_id} placeholder="uuid"
                onChange={(e) => setSections((p) => p.map((x, xi) => xi !== i ? x : {
                  ...x, refs: x.refs.map((rr, rri) => rri !== ri ? rr : { ...rr, entity_id: e.target.value }),
                }))}
                className="rounded border border-slate-600 bg-slate-800 p-1" />

              <button type="button" onClick={() => resolve.mutate(r.entity_id)}
                disabled={!r.entity_id.trim()}
                className="rounded bg-sky-700 px-2 py-1 text-sm hover:bg-sky-600">
                Resolve reference
              </button>
              {resolve.isError && <span role="alert" className="text-red-400">{(resolve.error as Error).message}</span>}
              {r.label !== null && <span data-testid={`ref-label-${i}`} className="text-emerald-300">{r.label}</span>}
            </div>
          ))}
        </div>
      ))}

      <button type="button" onClick={() => setSections((p) => [...p, emptySection()])}
        className="mr-2 rounded border border-slate-600 px-3 py-1 text-sm hover:border-sky-500">
        Add section
      </button>
      <button type="button" onClick={() => create.mutate()} disabled={create.isPending || !title.trim()}
        className="rounded bg-emerald-700 px-3 py-1 text-sm font-semibold hover:bg-emerald-600 disabled:opacity-50">
        Create report
      </button>
    </section>
  );
}

export function ReportsPage() {
  const qc = useQueryClient();
  const [reportType, setReportType] = useState("");
  const [status, setStatus] = useState("");
  const [building, setBuilding] = useState(false);

  const list = useQuery({
    queryKey: qk.reports.list({ report_type: reportType || undefined, status: status || undefined }),
    queryFn: () => listReports({ report_type: reportType || undefined, status: status || undefined }),
  });

  const publish = useMutation({
    mutationFn: (id: string) => publishReport(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.reports.all }),
  });

  return (
    <div className="p-4">
      <div className="mb-3 flex items-center justify-between">
        <h1 className="text-xl font-semibold">Reports</h1>
        <button type="button" onClick={() => setBuilding((b) => !b)}
          className="rounded bg-sky-700 px-3 py-1 text-sm hover:bg-sky-600">
          New report
        </button>
      </div>

      <div className="mb-3 flex gap-4">
        <label htmlFor="flt-type" className="text-sm">Report type filter</label>
        <select id="flt-type" value={reportType} onChange={(e) => setReportType(e.target.value)}
          className="rounded border border-slate-600 bg-slate-800 p-1">
          <option value="">All</option>
          <option value="strategic">Strategic</option>
          <option value="operational">Operational</option>
          <option value="tactical">Tactical</option>
        </select>

        <label htmlFor="flt-status" className="text-sm">Status filter</label>
        <select id="flt-status" value={status} onChange={(e) => setStatus(e.target.value)}
          className="rounded border border-slate-600 bg-slate-800 p-1">
          <option value="">All</option>
          <option value="draft">Draft</option>
          <option value="published">Published</option>
        </select>
      </div>

      {publish.isError && <p role="alert" className="text-red-400">{(publish.error as Error).message}</p>}
      {list.isLoading && <p>Loading reports…</p>}
      {list.isError && <p role="alert" className="text-red-400">Could not load reports.</p>}

      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-700 text-slate-400">
            <th className="py-2">Title</th><th>Type</th><th>Status</th><th>TLP</th><th />
          </tr>
        </thead>
        <tbody>
          {(list.data?.items ?? []).map((r) => (
            <tr key={r.id} className="border-b border-slate-800">
              <td className="py-2">{r.title}</td>
              <td>{r.report_type}</td>
              <td>{r.status}</td>
              <td><span data-testid={`tlp-${r.id}`}>{r.tlp}</span></td>
              <td className="text-right">
                {r.status === "draft" && (
                  <button type="button" aria-label={`Publish ${r.title}`}
                    onClick={() => publish.mutate(r.id)} disabled={publish.isPending}
                    className="rounded bg-emerald-700 px-2 py-1 text-xs hover:bg-emerald-600">
                    Publish
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {building && <Builder onClose={() => setBuilding(false)} />}
    </div>
  );
}
