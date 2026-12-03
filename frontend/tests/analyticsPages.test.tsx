import { beforeEach, describe, expect, it, vi } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor } from "@testing-library/react";

// P5-07 analytics pages (red-first): campaign timeline + targeting choropleth render through a
// mocked ECharts surface (jsdom has no canvas — the option objects themselves are unit-tested in
// analyticsCharts.test.ts; here we prove wiring: fetch → setOption, filter → refetch). The vuln
// overview is plain DOM and asserted directly.

const mocks = vi.hoisted(() => ({
  setOptionCalls: [] as Record<string, unknown>[],
  registeredMaps: {} as Record<string, unknown>,
}));

vi.mock("echarts", () => ({
  init: () => ({
    setOption: (opt: Record<string, unknown>) => mocks.setOptionCalls.push(opt),
    dispose: () => undefined,
    resize: () => undefined,
  }),
  registerMap: (name: string, geo: unknown) => {
    mocks.registeredMaps[name] = geo;
  },
}));

function authed() {
  server.use(
    http.get("/api/v1/auth/me", () =>
      HttpResponse.json({ user_id: "u1", email: "analyst@acme.example", role: "analyst", clearance_tlp: "GREEN" }),
    ),
  );
}

beforeEach(() => {
  mocks.setOptionCalls.length = 0; // the hoisted mock is module-level — isolate per test
});

function lastOption(): Record<string, unknown> {
  return mocks.setOptionCalls[mocks.setOptionCalls.length - 1];
}

describe("campaign timeline page (P5-07)", () => {
  it("fetches the feed and plots every campaign on the axis", async () => {
    authed();
    server.use(
      http.get("/api/v1/campaigns/timeline", () =>
        HttpResponse.json({
          total: 2,
          items: [
            { id: "c1", name: "Op Nightfall", is_active: true, first_seen: "2026-01-05T00:00:00Z", last_seen: "2026-03-01T00:00:00Z", actors: [{ id: "a1", name: "Actor One" }] },
            { id: "c2", name: "Op Undated", is_active: false, first_seen: null, last_seen: null, actors: [] },
          ],
        }),
      ),
    );

    renderApp("/timeline");
    await waitFor(() => expect(mocks.setOptionCalls.length).toBeGreaterThan(0));
    const opt = lastOption() as { yAxis: { data: string[] } };
    // Undated campaigns stay on the axis — visible, just without a bar.
    expect(opt.yAxis.data).toEqual(["Op Nightfall", "Op Undated"]);
  });
});

describe("targeting map page (P5-07)", () => {
  const summary = (sector: string | null) => ({
    countries: sector === "Media" ? [{ value: "RU", count: 1 }] : [{ value: "RU", count: 2 }, { value: "ZZ", count: 1 }],
    sectors: [
      { value: "Finance", count: 3 },
      { value: "Media", count: 1 },
    ],
  });

  it("renders the choropleth, warns about unmapped codes and refetches on sector filter", async () => {
    authed();
    const seenSectors: (string | null)[] = [];
    server.use(
      http.get("/api/v1/targeting/summary", ({ request }) => {
        const s = new URL(request.url).searchParams.get("sector");
        seenSectors.push(s);
        return HttpResponse.json(summary(s));
      }),
    );

    renderApp("/targeting");
    await waitFor(() => expect(mocks.setOptionCalls.length).toBeGreaterThan(0));
    const first = lastOption() as { series: { data: { name: string; value: number }[] }[] };
    expect(first.series[0].data).toEqual([
      { name: "Russia", value: 2 },
      // ZZ has no GeoJSON feature — it must NOT appear as a phantom region…
    ]);
    // …but the analyst is told, explicitly (the alert — not just the fallback chip list).
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/ZZ/);

    await u.selectOptions(await screen.findByLabelText(/sector filter/i), "Media");

    await waitFor(() => expect(seenSectors).toContain("Media"));
    const second = lastOption() as { series: { data: { name: string; value: number }[] }[] };
    expect(second.series[0].data).toEqual([{ name: "Russia", value: 1 }]);
  });
});

describe("vulnerability overview page (P5-07)", () => {
  it("shows KEV/CVSS/EPSS columns with enrichment values and server-side search", async () => {
    authed();
    const seenQ: (string | null)[] = [];
    server.use(
      http.get("/api/v1/vulnerabilities", ({ request }) => {
        seenQ.push(new URL(request.url).searchParams.get("q"));
        return HttpResponse.json({
          total: 1,
          items: [
            { id: "v1", cve_id: "CVE-2026-0001", vendor: "AcmeV", product: "Widget", name: "Widget RCE", date_added: "2026-01-01", due_date: "2026-02-01", ransomware: true, kev: true, cvss_score: 9.8, epss: 0.94, epss_percentile: 0.99 },
          ],
        });
      }),
    );

    renderApp("/vulnerabilities");
    expect(await screen.findByText("CVE-2026-0001")).toBeInTheDocument();
    for (const col of ["KEV", "CVSS", "EPSS"]) {
      expect(screen.getByRole("columnheader", { name: new RegExp(col, "i") })).toBeInTheDocument();
    }
    expect(screen.getByText("9.8")).toBeInTheDocument();
    expect(screen.getByText(/0\.94/)).toBeInTheDocument();

    await u.type(await screen.findByLabelText(/search vulnerabilities/i), "Widget");
    await waitFor(() => expect(seenQ).toContain("Widget"));
  });
});
