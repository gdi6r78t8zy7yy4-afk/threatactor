/**
 * Targeting map (P5-07): ECharts geo choropleth of actor targeting by country, with a server-side
 * sector filter (?sector= scopes countries to actors targeting that sector). Codes without a
 * GeoJSON feature are listed explicitly — the map must never under-render silently.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { init, type EChartsOption } from "echarts";

import { getTargetingSummary } from "../api/analytics";
import { qk } from "../api/queryKeys";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";
import { buildTargetingMapOption } from "../features/analyticsCharts";
import { ensureWorldMap, FEATURE_NAME_BY_ISO2 } from "../features/worldMap";

export function TargetingPage() {
  const [sector, setSector] = useState("");
  const summaryQ = useQuery({
    queryKey: qk.targeting(sector || null),
    queryFn: () => getTargetingSummary(sector || undefined),
  });
  const hostRef = useRef<HTMLDivElement | null>(null);

  const option = useMemo(
    () => (summaryQ.data ? buildTargetingMapOption(summaryQ.data, FEATURE_NAME_BY_ISO2) : null),
    [summaryQ.data],
  );

  useEffect(() => {
    if (!option || !hostRef.current) return;
    ensureWorldMap();
    const chart = init(hostRef.current);
    // Builders stay DOM-free/unit-testable and MapOption carries unmappedCodes for the
    // warning banner; echarts' typed entry point takes a pure option — cast at boundary.
    const { unmappedCodes: _ignored, ...echartsOption } = option;
    chart.setOption(echartsOption as unknown as EChartsOption);
    const onResize = () => chart.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chart.dispose();
    };
  }, [option]);

  if (summaryQ.isPending) return <LoadingView label="Loading targeting summary…" />;
  if (summaryQ.isError) return <ErrorView error={summaryQ.error} />;

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-lg font-semibold text-slate-100">Targeting Map</h2>
        <label htmlFor="sector-filter" className="sr-only">
          Sector filter
        </label>
        <select
          id="sector-filter"
          aria-label="Sector filter"
          value={sector}
          onChange={(e) => setSector(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200"
        >
          <option value="">All sectors</option>
          {summaryQ.data.sectors.map((s) => (
            <option key={s.value} value={s.value}>
              {s.value} ({s.count})
            </option>
          ))}
        </select>
      </div>

      {option && option.unmappedCodes.length > 0 && (
        <p role="alert" className="text-sm text-amber-400">
          Not shown on the map — no GeoJSON feature for: {option.unmappedCodes.join(", ")}
        </p>
      )}

      {summaryQ.data.countries.length === 0 ? (
        <EmptyView label="No country targeting data recorded yet." />
      ) : (
        <div ref={hostRef} data-testid="targeting-map" className="h-[520px] w-full" />
      )}

      {/* Accessible fallback — canvas maps are not screen-reader friendly. */}
      <ul className="flex flex-wrap gap-2 text-xs text-slate-400">
        {summaryQ.data.countries.slice(0, 12).map((c) => (
          <li key={c.value} className="rounded bg-slate-900 px-2 py-1">
            <span className="font-mono text-slate-300">{c.value}</span> · {c.count}
          </li>
        ))}
      </ul>
    </section>
  );
}
