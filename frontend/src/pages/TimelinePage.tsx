/**
 * Campaign timeline (P5-07). ECharts custom-series spans over first_seen→last_seen — the span of
 * RECORDED involvement, not a claim about when the campaign actually ran. Undated campaigns stay
 * on the axis so nothing disappears silently; active ones render brighter.
 */

import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { init, type EChartsOption } from "echarts";

import { getCampaignTimeline } from "../api/analytics";
import { qk } from "../api/queryKeys";
import { EmptyView, ErrorView, LoadingView } from "../components/StateViews";
import { buildTimelineOption } from "../features/analyticsCharts";

export function TimelinePage() {
  const timelineQ = useQuery({ queryKey: qk.campaignTimeline, queryFn: getCampaignTimeline });
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!timelineQ.data || !hostRef.current) return;
    const chart = init(hostRef.current);
    // Local option type is intentionally loose (unit-testable builder, DOM-free) —
    // cast at the echarts boundary.
    chart.setOption(buildTimelineOption(timelineQ.data) as unknown as EChartsOption);
    const onResize = () => chart.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chart.dispose();
    };
  }, [timelineQ.data]);

  if (timelineQ.isPending) return <LoadingView label="Loading campaign timeline…" />;
  if (timelineQ.isError) return <ErrorView error={timelineQ.error} />;
  if (timelineQ.data.items.length === 0) {
    return <EmptyView label="No campaigns recorded yet." />;
  }

  return (
    <section className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-100">Campaign Timeline</h2>
      <p className="text-xs text-slate-500">
        Spans show recorded involvement (first/last observation), not campaign reality claims.
      </p>
      <div ref={hostRef} data-testid="timeline-chart" className="h-[480px] w-full" />
    </section>
  );
}
