/**
 * Vulnerability overview (P5-07): KEV feed enriched with CVSS/EPSS where available. Enrichment
 * gaps render as "—" rather than zeros — a missing score is unknown, not low risk. Filters run
 * server-side against the P5-03 feed.
 */

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";

import { listVulnerabilities } from "../api/analytics";
import { qk } from "../api/queryKeys";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";

const YES_NO = [
  { v: "", label: "All" },
  { v: "yes", label: "Yes" },
  { v: "no", label: "No" },
];

const parseBool = (v: string): boolean | undefined =>
  v === "" ? undefined : v === "yes";

export function VulnerabilitiesPage() {
  const [q, setQ] = useState("");
  const [kev, setKev] = useState("");
  const [ransomware, setRansomware] = useState("");

  const filters = { q: q || undefined, kev: parseBool(kev), ransomware: parseBool(ransomware) };
  const vulnQ = useQuery({
    queryKey: qk.vulnerabilities(filters),
    queryFn: () => listVulnerabilities(filters),
  });

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold text-slate-100">Vulnerability Overview</h2>
        <label htmlFor="vuln-search" className="sr-only">
          Search vulnerabilities
        </label>
        <input
          id="vuln-search"
          aria-label="Search vulnerabilities"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="CVE, vendor or product…"
          className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm text-slate-200"
        />
        <label htmlFor="kev-filter" className="sr-only">
          KEV only
        </label>
        <select id="kev-filter" aria-label="KEV filter" value={kev} onChange={(e) => setKev(e.target.value)} className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200">
          {YES_NO.map((o) => (
            <option key={o.v} value={o.v}>
              KEV: {o.label}
            </option>
          ))}
        </select>
        <label htmlFor="ransomware-filter" className="sr-only">
          Ransomware-linked only
        </label>
        <select id="ransomware-filter" aria-label="Ransomware filter" value={ransomware} onChange={(e) => setRansomware(e.target.value)} className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200">
          {YES_NO.map((o) => (
            <option key={o.v} value={o.v}>
              Ransomware: {o.label}
            </option>
          ))}
        </select>
      </div>

      {vulnQ.isPending && <LoadingView label="Loading vulnerabilities…" />}
      {vulnQ.isError && <ErrorView error={vulnQ.error} />}
      {vulnQ.data && vulnQ.data.items.length === 0 && (
        <EmptyView label="No vulnerabilities match the current filters." />
      )}

      {vulnQ.data && vulnQ.data.items.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead className="text-xs uppercase text-slate-500">
            <tr>
              <th className="py-1 pr-3">CVE</th>
              <th className="py-1 pr-3">Name</th>
              <th className="py-1 pr-3">Vendor / Product</th>
              <th className="py-1 pr-3">Added</th>
              <th className="py-1 pr-3">Due</th>
              <th className="py-1 pr-3">Ransomware</th>
              <th className="py-1 pr-3">KEV</th>
              <th className="py-1 pr-3">CVSS</th>
              <th className="py-1">EPSS</th>
            </tr>
          </thead>
          <tbody className="text-slate-300">
            {vulnQ.data.items.map((v) => (
              <tr key={v.id} className="border-t border-slate-800">
                <td className="py-1.5 pr-3 font-mono text-slate-200">{v.cve_id}</td>
                <td className="py-1.5 pr-3">{v.name}</td>
                <td className="py-1.5 pr-3">
                  {v.vendor ?? "—"} / {v.product ?? "—"}
                </td>
                <td className="py-1.5 pr-3">{v.date_added}</td>
                <td className="py-1.5 pr-3">{v.due_date ?? "—"}</td>
                <td className="py-1.5 pr-3">
                  {v.ransomware ? (
                    <span className="rounded bg-red-950 px-1.5 py-0.5 text-xs text-red-400">linked</span>
                  ) : (
                    "—"
                  )}
                </td>
                <td className="py-1.5 pr-3">
                  {v.kev ? (
                    <span className="rounded bg-sky-950 px-1.5 py-0.5 text-xs text-sky-400">KEV</span>
                  ) : (
                    "—"
                  )}
                </td>
                {/* Unknown enrichment stays unknown — never rendered as 0. */}
                <td className="py-1.5 pr-3 font-mono">{v.cvss_score ?? "—"}</td>
                <td className="py-1.5 font-mono" title={v.epss_percentile != null ? `percentile ${v.epss_percentile}` : undefined}>
                  {v.epss ?? "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {vulnQ.data && vulnQ.data.total > vulnQ.data.items.length && (
        <p className="text-xs text-slate-500">Showing {vulnQ.data.items.length} of {vulnQ.data.total}.</p>
      )}
    </section>
  );
}
