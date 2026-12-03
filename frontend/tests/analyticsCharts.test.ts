import { describe, expect, it } from "vitest";

import {
  buildTargetingMapOption,
  buildTimelineOption,
  type CampaignTimelinePayload,
  type TargetingSummary,
} from "../src/features/analyticsCharts";

// P5-07 chart models: pure option builders so the data→visual mapping is unit-testable without
// a canvas. The choropleth NEVER silently drops countries — every unmapped code is surfaced.

const timeline: CampaignTimelinePayload = {
  total: 3,
  items: [
    {
      id: "c1", name: "Op Nightfall", is_active: true,
      first_seen: "2026-01-05T00:00:00Z", last_seen: "2026-03-01T00:00:00Z",
      actors: [{ id: "a1", name: "Actor One" }],
    },
    {
      id: "c2", name: "Op Quiet", is_active: false,
      first_seen: null, last_seen: null, actors: [],
    },
    {
      id: "c3", name: "Op Long", is_active: true,
      first_seen: "2025-11-01T00:00:00Z", last_seen: "2026-02-01T00:00:00Z",
      actors: [{ id: "a1", name: "Actor One" }, { id: "a2", name: "Actor Two" }],
    },
  ],
};

const byCode: Record<string, string> = { RU: "Russia", DE: "Germany" };

describe("campaign timeline option (P5-07)", () => {
  it("plots one bar per campaign with a recorded span; axis lists every campaign", () => {
    const opt = buildTimelineOption(timeline);
    // Every campaign is on the axis — an undated campaign must be visible, not hidden.
    expect(opt.yAxis.data).toEqual(["Op Nightfall", "Op Quiet", "Op Long"]);

    const bars = opt.series[0].data;
    // Only dated campaigns get bars; value carries [yIndex, startMs, endMs] for renderItem.
    expect(bars).toHaveLength(2);
    const nightfall = bars.find((b) => b.name === "Op Nightfall")!;
    expect(nightfall.value[0]).toBe(0); // axis index of its campaign
    expect(new Date(nightfall.value[1]).toISOString()).toContain("2026-01-05");
    expect(new Date(nightfall.value[2]).toISOString()).toContain("2026-03-01");
  });

  it("is deterministic: same payload → identical option", () => {
    expect(JSON.stringify(buildTimelineOption(timeline))).toEqual(
      JSON.stringify(buildTimelineOption(timeline)),
    );
  });
});

describe("targeting choropleth option (P5-07)", () => {
  const summary: TargetingSummary = {
    countries: [
      { value: "RU", count: 4 },
      { value: "DE", count: 2 },
      { value: "ZZ", count: 1 }, // no feature in the world GeoJSON
    ],
    sectors: [{ value: "Finance", count: 3 }],
  };

  it("maps ISO codes to GeoJSON feature names and reports unmapped codes explicitly", () => {
    const opt = buildTargetingMapOption(summary, byCode);
    expect(opt.series[0].data).toEqual([
      { name: "Russia", value: 4 },
      { name: "Germany", value: 2 },
    ]);
    // Rule: never under-render silently — ZZ must be named to the analyst.
    expect(opt.unmappedCodes).toEqual(["ZZ"]);
    expect(opt.geo.map).toBe("world");
  });

  it("empty summary yields an empty data set, not a crash", () => {
    const opt = buildTargetingMapOption({ countries: [], sectors: [] }, byCode);
    expect(opt.series[0].data).toEqual([]);
    expect(opt.unmappedCodes).toEqual([]);
  });
});
