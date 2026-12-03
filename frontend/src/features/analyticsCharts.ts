/**
 * Pure ECharts option builders for P5-07 analytics views. Kept free of any DOM/echarts import so
 * the data→visual mapping is unit-testable without a canvas (see tests/analyticsCharts.test.ts).
 * Choropleth rule: countries whose code has no GeoJSON feature are NEVER silently dropped — they
 * come back in `unmappedCodes` for an explicit UI warning.
 */

export interface TimelineActor {
  id: string;
  name: string;
}

export interface CampaignTimelineItem {
  id: string;
  name: string;
  is_active: boolean;
  first_seen: string | null;
  last_seen: string | null;
  actors: TimelineActor[];
}

export interface CampaignTimelinePayload {
  total: number;
  items: CampaignTimelineItem[];
}

export interface TargetCount {
  value: string;
  count: number;
}

export interface TargetingSummary {
  countries: TargetCount[];
  sectors: TargetCount[];
}

export interface TimelineBar {
  name: string;
  /** [yAxisIndex, startMs, endMs] — consumed by renderItem. */
  value: [number, number, number];
  is_active: boolean;
  actorNames: string[];
  itemStyle: { fill: string };
}

export interface TimelineOption {
  tooltip: Record<string, unknown>;
  xAxis: Record<string, unknown>;
  yAxis: { type: "category"; data: string[]; inverse?: boolean };
  series: [{ type: "custom"; renderItem: unknown; encode: Record<string, unknown>; data: TimelineBar[] }];
}

/** One bar per campaign with a recorded span; undated campaigns stay visible on the axis. */
export function buildTimelineOption(timeline: CampaignTimelinePayload): TimelineOption {
  const names = timeline.items.map((c) => c.name);
  const bars: TimelineBar[] = [];
  timeline.items.forEach((c, i) => {
    if (!c.first_seen || !c.last_seen) return; // span unknown — visible on axis, no bar
    bars.push({
      name: c.name,
      value: [i, Date.parse(c.first_seen), Date.parse(c.last_seen)],
      is_active: c.is_active,
      actorNames: c.actors.map((a) => a.name),
      // Active campaigns read brighter — encoding lives in the data, not render logic.
      itemStyle: { fill: c.is_active ? "#38bdf8" : "#64748b" },
    });
  });

  const renderItem = (_params: unknown, api: {
    coord: (v: [number, number]) => [number, number];
    value: (i: number) => number;
    size: (v: [number, number]) => [number, number];
    style: () => Record<string, unknown>;
  }) => {
    const start = api.coord([api.value(1), api.value(0)]);
    const end = api.coord([api.value(2), api.value(0)]);
    const height = api.size([0, 1])[1] * 0.5;
    return {
      type: "rect",
      shape: { x: start[0], y: start[1] - height / 2, width: Math.max(end[0] - start[0], 2), height },
      style: api.style(),
    };
  };

  return {
    tooltip: {
      trigger: "item",
      formatter: (p: { data?: TimelineBar }) => {
        const d = p.data;
        if (!d) return "";
        const span = `${new Date(d.value[1]).toLocaleDateString()} → ${new Date(d.value[2]).toLocaleDateString()}`;
        return `${d.name} · ${span}${d.is_active ? " · active" : ""}<br/>actors: ${d.actorNames.join(", ") || "—"}`;
      },
    },
    xAxis: { type: "time" },
    yAxis: { type: "category", data: names, inverse: true },
    series: [
      {
        type: "custom",
        renderItem,
        encode: { x: [1, 2], y: 0 },
        data: bars,
      },
    ],
  };
}

export interface MapOption {
  geo: { map: string };
  visualMap: Record<string, unknown>;
  series: [{ type: "map"; map: string; data: { name: string; value: number }[] }];
  unmappedCodes: string[];
}

/** ISO2 → GeoJSON feature name via the generated table; unknown codes are reported, not hidden. */
export function buildTargetingMapOption(
  summary: TargetingSummary,
  featureNameByIso2: Record<string, string>,
): MapOption {
  const data: { name: string; value: number }[] = [];
  const unmappedCodes: string[] = [];
  for (const c of summary.countries) {
    const feature = featureNameByIso2[c.value];
    if (feature) data.push({ name: feature, value: c.count });
    else unmappedCodes.push(c.value);
  }

  return {
    geo: { map: "world" },
    visualMap: {
      min: 0,
      max: Math.max(1, ...summary.countries.map((c) => c.count)),
      left: "left",
      bottom: 20,
      text: ["targeted by many actors", "few"],
      inRange: { color: ["#1e293b", "#0ea5e9", "#f59e0b"] },
      calculable: true,
    },
    series: [{ type: "map", map: "world", data }],
    unmappedCodes,
  };
}
