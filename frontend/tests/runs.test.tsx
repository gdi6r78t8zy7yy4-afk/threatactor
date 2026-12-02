import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor, within } from "@testing-library/react";

// P3-07 ingestion health UI contract (red-first): runs list with status/counts/error summaries,
// admin-only trigger buttons wired to the API with query invalidation, source reliability panel,
// and the three async states.

const me = (role: string) => ({
  user_id: "u1",
  email: `${role}@acme.example`,
  role,
  clearance_tlp: "GREEN",
});

function authedAs(role: string) {
  server.use(
    http.get("/api/v1/auth/me", () => HttpResponse.json(me(role))),
    http.post("/api/v1/auth/refresh", () =>
      HttpResponse.json(
        { error: { code: "authentication_required", message: "no session", details: {} } },
        { status: 401 },
      ),
    ),
  );
}

const RUNS = [
  {
    id: "r1", connector: "cisa_kev", status: "failed", trigger: "scheduled",
    started_at: "2026-12-02T10:00:00Z", finished_at: "2026-12-02T10:05:00Z",
    records_ingested: 0, error_summary: "TimeoutError: read timed out",
  },
  {
    id: "r2", connector: "mitre_attack", status: "success", trigger: "scheduled",
    started_at: "2026-12-02T09:00:00Z", finished_at: "2026-12-02T09:02:00Z",
    records_ingested: 840, error_summary: null,
  },
];

const SOURCES = [
  { id: "s1", publisher: "CISA", kind: "government", reliability: "B", credibility: "2", url: null },
];

function runsHandler(getCalls: number[] = []) {
  server.use(
    http.get("/api/v1/collection-runs", () => {
      getCalls.push(1);
      return HttpResponse.json({ items: RUNS, total: RUNS.length, connectors: ["mitre_attack", "cisa_kev"] });
    }),
    http.get("/api/v1/sources", () => HttpResponse.json({ items: SOURCES, total: 1 })),
  );
  return getCalls;
}

describe("ingestion runs page", () => {
  it("lists runs with status, counts and error summaries for analysts — no trigger controls", async () => {
    authedAs("analyst");
    runsHandler();
    renderApp("/runs");
    expect(await screen.findByRole("status")).toBeInTheDocument();

    const row = await screen.findByText("mitre_attack");
    expect(row).toBeInTheDocument();
    expect(screen.getByText("840")).toBeInTheDocument();
    expect(screen.getByText(/timed out/i)).toBeInTheDocument();

    // Analysts read health but never trigger collection.
    expect(screen.queryByRole("button", { name: /run mitre_attack/i })).not.toBeInTheDocument();
  });

  it("admin sees per-connector trigger buttons that POST and refetch the list", async () => {
    authedAs("admin");
    const getCalls = runsHandler();
    const posts: string[] = [];
    server.use(
      http.post("/api/v1/collection-runs/:name/trigger", ({ params }) => {
        posts.push(String(params.name));
        return HttpResponse.json({
          run_id: "r9", connector: String(params.name), status: "success", records_ingested: 5,
        });
      }),
    );
    renderApp("/runs");
    await screen.findByText("mitre_attack");

    const btn = await screen.findByRole("button", { name: /run mitre_attack/i });
    await u.click(btn);
    await waitFor(() => expect(posts).toContain("mitre_attack"));
    // Invalidation must refetch the runs list after a successful trigger.
    await waitFor(() => expect(getCalls.length).toBeGreaterThan(1));
  });

  it("shows source reliability where ingested records surface", async () => {
    authedAs("analyst");
    runsHandler();
    renderApp("/runs");
    const panel = await screen.findByRole("region", { name: /source reliability/i });
    expect(within(panel).getByText("CISA")).toBeInTheDocument();
    expect(within(panel).getByText(/reliability B/i)).toBeInTheDocument();
  });

  it("empty state explains when there are no runs yet", async () => {
    authedAs("analyst");
    server.use(
      http.get("/api/v1/collection-runs", () =>
        HttpResponse.json({ items: [], total: 0, connectors: ["mitre_attack"] })),
      http.get("/api/v1/sources", () => HttpResponse.json({ items: [], total: 0 })),
    );
    renderApp("/runs");
    expect(await screen.findByText(/no collection runs/i)).toBeInTheDocument();
  });

  it("error state surfaces the envelope message with retry", async () => {
    authedAs("analyst");
    server.use(
      http.get("/api/v1/collection-runs", () =>
        HttpResponse.json(
          { error: { code: "internal_error", message: "Runs unavailable right now", details: {} } },
          { status: 500 },
        )),
      http.get("/api/v1/sources", () => HttpResponse.json({ items: [], total: 0 })),
    );
    renderApp("/runs");
    expect(await screen.findByRole("alert")).toHaveTextContent(/Runs unavailable right now/i);
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
  });

  it("nav exposes the Ingestion page to every role", async () => {
    authedAs("reader");
    runsHandler();
    renderApp("/actors");
    const link = await screen.findByRole("link", { name: /ingestion/i });
    expect(link).toHaveAttribute("href", "/runs");
  });
});
