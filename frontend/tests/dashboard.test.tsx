import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor, within } from "@testing-library/react";

// P5-05 dashboard grid contract (red-first): the board renders the SERVER-SIDE layout; an
// empty saved layout seeds defaults from the widget registry; add/remove/resize persist via
// PUT with optimistic expected_version and a 409 forces a refetch rather than a clobber;
// every widget carries its own loading/error/empty state.

const me = { user_id: "u1", email: "analyst@acme.example", role: "analyst", clearance_tlp: "GREEN" };

function authed() {
  server.use(http.get("/api/v1/auth/me", () => HttpResponse.json(me)));
}

const WIDGETS = [
  { key: "collection-status", title: "Collection Status", description: null, default_w: 6, default_h: 3, schema_version: 1, config: {} },
  { key: "pending-edges", title: "Pending Relationships", description: null, default_w: 4, default_h: 2, schema_version: 1, config: {} },
  { key: "recent-campaigns", title: "Recent Campaigns", description: null, default_w: 4, default_h: 3, schema_version: 1, config: {} },
  { key: "top-actors", title: "Top Actors", description: null, default_w: 6, default_h: 3, schema_version: 1, config: {} },
];

const RUNS = [
  { id: "r1", connector: "cisa_kev", status: "failed", trigger: "scheduled", started_at: "2026-12-02T10:00:00Z", finished_at: null, records_ingested: 0, error_summary: "TimeoutError" },
  { id: "r2", connector: "mitre_attack", status: "success", trigger: "scheduled", started_at: "2026-12-02T09:00:00Z", finished_at: null, records_ingested: 840, error_summary: null },
];

function baseHandlers(layoutGetCalls: number[] = []) {
  server.use(
    http.get("/api/v1/widgets", () => HttpResponse.json({ total: WIDGETS.length, items: WIDGETS })),
    http.get("/api/v1/dashboard/layout", () => {
      layoutGetCalls.push(1);
      return HttpResponse.json({ layout: LAYOUT, version: 3 });
    }),
    http.get("/api/v1/collection-runs", () =>
      HttpResponse.json({ items: RUNS, total: RUNS.length, connectors: ["cisa_kev", "mitre_attack"] }),
    ),
    http.get("/api/v1/relationships", () =>
      HttpResponse.json({ total: 3, items: [] }),
    ),
    http.get("/api/v1/campaigns", () =>
      HttpResponse.json({
        total: 1,
        items: [{ id: "c1", name: "Op Nightfall", description: null, is_active: true, created_by: null, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z" }],
      }),
    ),
    http.get("/api/v1/analytics/top-actors", () =>
      HttpResponse.json({
        dimension: "activity",
        items: [{ actor_id: "a1", name: "APT-Demo", score: 60, rationale: "3 kill-chain observation(s) in last 90 days × 20 pts (cap 100)" }],
      }),
    ),
  );
  return layoutGetCalls;
}

const LAYOUT = [
  { widget_key: "collection-status", x: 0, y: 0, w: 6, h: 3 },
  { widget_key: "pending-edges", x: 6, y: 0, w: 4, h: 2 },
  { widget_key: "recent-campaigns", x: 10, y: 0, w: 2, h: 3 },
  { widget_key: "top-actors", x: 0, y: 3, w: 6, h: 3 },
];

function tile(title: string): HTMLElement {
  const heading = screen.getByRole("heading", { name: title });
  return (heading.closest("[data-widget]") as HTMLElement) ?? heading;
}

describe("dashboard grid (P5-05)", () => {
  it("renders the saved server layout with live data in every widget", async () => {
    authed();
    baseHandlers();
    renderApp("/");

    await screen.findByRole("heading", { name: "Collection Status" });
    expect(screen.getByRole("heading", { name: "Pending Relationships" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Recent Campaigns" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Top Actors" })).toBeInTheDocument();

    // Widget bodies hydrate from their own feeds.
    expect(await within(tile("Collection Status")).findByText("mitre_attack")).toBeInTheDocument();
    await within(tile("Pending Relationships")).findByText(/3/);
    const reviewLink = await within(tile("Pending Relationships")).findByRole("link", { name: /review/i });
    expect(reviewLink).toHaveAttribute("href", "/relationships");
    expect(await within(tile("Recent Campaigns")).findByText("Op Nightfall")).toBeInTheDocument();
    expect(await within(tile("Top Actors")).findByText("APT-Demo")).toBeInTheDocument();
  });

  it("seeds the default board from the registry when no layout is saved", async () => {
    authed();
    server.use(
      http.get("/api/v1/widgets", () => HttpResponse.json({ total: WIDGETS.length, items: WIDGETS })),
      http.get("/api/v1/dashboard/layout", () => HttpResponse.json({ layout: [], version: 0 })),
      http.get("/api/v1/collection-runs", () => HttpResponse.json({ items: RUNS, total: 2, connectors: [] })),
      http.get("/api/v1/relationships", () => HttpResponse.json({ total: 0, items: [] })),
      http.get("/api/v1/campaigns", () => HttpResponse.json({ total: 0, items: [] })),
      http.get("/api/v1/analytics/top-actors", () => HttpResponse.json({ dimension: "activity", items: [] })),
    );
    renderApp("/");

    await screen.findByRole("heading", { name: "Top Actors" });
    expect(screen.getByRole("heading", { name: "Collection Status" })).toBeInTheDocument();
  });

  it("removing a widget PUTs the remaining tiles with expected_version and drops it", async () => {
    authed();
    let putBody: Record<string, unknown> | null = null;
    baseHandlers();
    server.use(
      http.get("/api/v1/dashboard/layout", () =>
        HttpResponse.json({ layout: LAYOUT.slice(0, 2), version: 3 }),
      ),
      http.put("/api/v1/dashboard/layout", async ({ request }) => {
        putBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ layout: (putBody as { layout: unknown[] }).layout, version: 4 });
      }),
    );

    renderApp("/");
    const heading = await screen.findByRole("heading", { name: "Pending Relationships" });
    const pendingTile = await within(heading.closest("[data-widget]") as HTMLElement).findByText(/3/);
    expect(pendingTile).toBeTruthy();

    await u.click(screen.getByRole("button", { name: /remove Pending Relationships/i }));

    await waitFor(() => expect(putBody).not.toBeNull());
    const body = putBody as unknown as { layout: { widget_key: string }[]; expected_version: number };
    expect(body.expected_version).toBe(3);
    expect(body.layout.map((t) => t.widget_key)).toEqual(["collection-status"]);

    await waitFor(() =>
      expect(screen.queryByRole("heading", { name: "Pending Relationships" })).not.toBeInTheDocument(),
    );
  });

  it("adding a widget from the registry persists via PUT with expected_version", async () => {
    authed();
    let putBody: Record<string, unknown> | null = null;
    baseHandlers();
    server.use(
      http.get("/api/v1/dashboard/layout", () =>
        HttpResponse.json({ layout: [LAYOUT[3]], version: 5 }),
      ),
      http.put("/api/v1/dashboard/layout", async ({ request }) => {
        putBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ layout: (putBody as { layout: unknown[] }).layout, version: 6 });
      }),
    );

    renderApp("/");
    await screen.findByRole("heading", { name: "Top Actors" });
    expect(screen.queryByRole("heading", { name: "Recent Campaigns" })).not.toBeInTheDocument();

    const picker = await screen.findByRole("combobox", { name: /add widget/i });
    await u.selectOptions(picker, "recent-campaigns");
    await u.click(screen.getByRole("button", { name: /^add$/i }));

    await waitFor(() => expect(putBody).not.toBeNull());
    const body = putBody as unknown as { layout: { widget_key: string }[]; expected_version: number };
    expect(body.expected_version).toBe(5);
    expect(body.layout.map((t) => t.widget_key).sort()).toEqual(["recent-campaigns", "top-actors"]);

    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Recent Campaigns" })).toBeInTheDocument(),
    );
  });

  it("a stale-write 409 refetches the layout instead of clobbering it", async () => {
    authed();
    const getCalls = baseHandlers();
    let version = 7;
    server.use(
      http.get("/api/v1/dashboard/layout", () => {
        getCalls.push(1);
        return HttpResponse.json({ layout: LAYOUT.slice(0, 2), version });
      }),
      http.put("/api/v1/dashboard/layout", () =>
        HttpResponse.json(
          { error: { code: "conflict", message: "Layout changed elsewhere; reload and retry.", details: {} } },
          { status: 409 },
        ),
      ),
    );

    renderApp("/");
    await screen.findByRole("heading", { name: "Pending Relationships" });
    const before = getCalls.length;

    await u.click(screen.getByRole("button", { name: /remove Pending Relationships/i }));

    // The conflict must trigger a fresh GET (refetch), not silently succeed.
    await waitFor(() => expect(getCalls.length).toBeGreaterThan(before), { timeout: 3000 });
    void version;
  });

  it("a failing widget feed shows an error state without taking down the board", async () => {
    authed();
    baseHandlers();
    server.use(
      http.get("/api/v1/analytics/top-actors", () =>
        HttpResponse.json({ error: { code: "internal_error", message: "boom", details: {} } }, { status: 500 }),
      ),
    );

    renderApp("/");
    const topTile = await screen.findByRole("heading", { name: "Top Actors" });
    expect(
      await within(topTile.closest("[data-widget]") as HTMLElement).findByRole("alert"),
    ).toBeInTheDocument();
    // Other widgets still render.
    expect(screen.getByRole("heading", { name: "Collection Status" })).toBeInTheDocument();
  });

  it("empty feeds render empty states", async () => {
    authed();
    baseHandlers();
    server.use(
      http.get("/api/v1/dashboard/layout", () => HttpResponse.json({ layout: [{ widget_key: "recent-campaigns", x: 0, y: 0, w: 4, h: 3 }], version: 1 })),
      http.get("/api/v1/campaigns", () => HttpResponse.json({ total: 0, items: [] })),
    );

    renderApp("/");
    const campaigns = await screen.findByRole("heading", { name: "Recent Campaigns" });
    expect(
      await within(campaigns.closest("[data-widget]") as HTMLElement).findByText(/no campaigns/i),
    ).toBeInTheDocument();
  });
});
