import { describe, expect, it, vi } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, within } from "@testing-library/react";

// P5-06 actor workspace (red-first): tabbed detail page; Relationships tab renders the P5-01
// graph on an @xyflow/react canvas with a "showing N of M" truncation banner computed from
// degree_total, per-node expand affordances re-fetching deeper graphs and merging them, and
// pending edges surfaced for review. Edge colour tiering is covered as a pure model function.

const A = "aaaaaaaa-0000-0000-0000-000000000001";
const C1 = "bbbbbbbb-0000-0000-0000-000000000002";
const B = "cccccccc-0000-0000-0000-000000000003";

const ACTOR = {
  id: A, name: "Root Actor", description: null, is_active: true,
  created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  aliases: [{ id: "al1", alias: "Fancy Bear", source_name: "Mandiant", source_url: null, note: null, collected_at: "2026-01-01T00:00:00Z" }],
  external_ids: [], motivations: [], targets: [], capabilities: [],
};

const GRAPH = {
  root_id: A, depth: 2,
  nodes: [
    { id: A, type: "threat_actor", label: "Root Actor", truncated: false, degree_total: 2 },
    { id: C1, type: "campaign", label: "Op Nightfall", truncated: true, degree_total: 7 },
    { id: B, type: "threat_actor", label: "Peer B", truncated: false, degree_total: 1 },
  ],
  edges: [
    { id: "e1", src_type: "threat_actor", src_id: A, dst_type: "campaign", dst_id: C1, edge_type: "same-campaign", confidence: "assessed", review_state: "accepted" },
    { id: "e2", src_type: "threat_actor", src_id: B, dst_type: "campaign", dst_id: C1, edge_type: "same-campaign", confidence: "suspected", review_state: "pending" },
  ],
  truncated: true,
};

function authedAs(role: string) {
  server.use(
    http.get("/api/v1/auth/me", () =>
      HttpResponse.json({ user_id: "u1", email: `${role}@acme.example`, role, clearance_tlp: "GREEN" }),
    ),
  );
}

function baseHandlers() {
  server.use(
    http.get(`/api/v1/actors/${A}`, () => HttpResponse.json(ACTOR)),
    http.get(`/api/v1/actors/${A}/assessments`, () => HttpResponse.json({ items: [] })),
    http.get(`/api/v1/actors/${A}/graph`, () => HttpResponse.json(GRAPH)),
  );
}

async function openTab(name: string) {
  await u.click(await screen.findByRole("tab", { name }));
}

describe("actor workspace tabs (P5-06)", () => {
  it("renders five tabs with Overview active by default showing alias provenance", async () => {
    authedAs("analyst");
    baseHandlers();
    renderApp(`/actors/${A}`);

    for (const t of ["Overview", "Techniques", "Relationships", "Assessments", "Attribution"]) {
      expect(await screen.findByRole("tab", { name: t })).toBeInTheDocument();
    }
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("Fancy Bear")).toBeInTheDocument();
    // Canvas is lazy — only mounted on its tab.
    expect(document.querySelector(".react-flow")).toBeNull();
  });

  it("Relationships tab renders the graph with a showing-N-of-M truncation banner", async () => {
    authedAs("analyst");
    baseHandlers();
    renderApp(`/actors/${A}`);

    await openTab("Relationships");
    await screen.findByText("Op Nightfall");
    expect(document.querySelector(".react-flow")).not.toBeNull();
    // React Flow renders a measurement copy of each node — query all instances.
    expect(screen.getAllByText("Peer B").length).toBeGreaterThan(0);
    // A shows 1 of 2 (hidden 1), C1 shows 2 of 7 (hidden 5) → M = 3 rendered + 6 hidden = 9.
    expect(await screen.findByRole("status", { name: /truncat/i })).toHaveTextContent(/showing 3 of 9/i);
  });

  it("expanding a truncated node re-fetches its graph and merges the new nodes in", async () => {
    authedAs("analyst");
    let expandCalls = 0;
    baseHandlers();
    server.use(
      http.get(`/api/v1/entities/campaign/${C1}/graph`, ({ request }) => {
        expandCalls += 1;
        const depth = new URL(request.url).searchParams.get("depth");
        return HttpResponse.json({
          root_id: C1, depth: Number(depth),
          nodes: [
            { id: C1, type: "campaign", label: "Op Nightfall", truncated: false, degree_total: 2 },
            { id: "dddddddd-0000-0000-0000-000000000004", type: "threat_actor", label: "Hidden Peer", truncated: false, degree_total: 1 },
          ],
          edges: [
            { id: "e3", src_type: "threat_actor", src_id: "dddddddd-0000-0000-0000-000000000004", dst_type: "campaign", dst_id: C1, edge_type: "same-campaign", confidence: "confirmed", review_state: "accepted" },
          ],
          truncated: false,
        });
      }),
    );

    renderApp(`/actors/${A}`);
    await openTab("Relationships");
    await screen.findByText("Op Nightfall");

    await u.click(await screen.findByRole("button", { name: /expand Op Nightfall/i }));

    expect(await screen.findByText("Hidden Peer")).toBeInTheDocument();
    expect(expandCalls).toBe(1);
  });

  it("pending edges are surfaced with review actions for analysts (POST decision)", async () => {
    authedAs("analyst");
    let posted: Record<string, unknown> | null = null;
    baseHandlers();
    server.use(
      http.post("/api/v1/relationships/e2/review", async ({ request }) => {
        posted = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ id: "e2" });
      }),
    );

    renderApp(`/actors/${A}`);
    await openTab("Relationships");
    const panel = await screen.findByRole("region", { name: /pending review/i });
    expect(within(panel).getByText(/Peer B/)).toBeInTheDocument();

    await u.click(within(panel).getByRole("button", { name: /^accept$/i }));
    await vi.waitFor(() => expect(posted).toEqual({ decision: "accept" }));
  });

  it("readers see pending edges but no review actions", async () => {
    authedAs("reader");
    baseHandlers();
    renderApp(`/actors/${A}`);

    await openTab("Relationships");
    const panel = await screen.findByRole("region", { name: /pending review/i });
    expect(within(panel).queryByRole("button", { name: /^accept$/i })).not.toBeInTheDocument();
  });

  it("Techniques tab lists mappings with tactic and inference basis", async () => {
    authedAs("analyst");
    baseHandlers();
    server.use(
      http.get(`/api/v1/actors/${A}/technique-mappings`, () =>
        HttpResponse.json({
          total: 1,
          items: [{
            id: "m1", actor_id: A, technique_id: "T1566.001", technique_name: "Spearphishing Attachment",
            matrix: "enterprise", tactic: "initial-access", inference_basis: "source-asserted",
            author_id: null, first_seen: null, last_seen: null, stale: false, evidence_ids: [],
          }],
        }),
      ),
    );

    renderApp(`/actors/${A}`);
    await openTab("Techniques");
    expect(await screen.findByText("Spearphishing Attachment")).toBeInTheDocument();
    expect(screen.getByText(/source-asserted/)).toBeInTheDocument();
  });

  it("Attribution tab lists statements for the actor", async () => {
    authedAs("analyst");
    baseHandlers();
    server.use(
      http.get("/api/v1/attribution-statements", ({ request }) => {
        if (new URL(request.url).searchParams.get("actor_id") !== A) return HttpResponse.json({ total: 0, items: [] });
        return HttpResponse.json({
          total: 1,
          items: [{
            id: "s1", question: "Who ran the watering hole?", subject_actor_id: A, level: "likely",
            hypotheses: [], ach_matrix: null, alternatives_considered: null, analyst_id: "u1",
            evidence_ids: [], created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
          }],
        });
      }),
    );

    renderApp(`/actors/${A}`);
    await openTab("Attribution");
    expect(await screen.findByText(/watering hole/i)).toBeInTheDocument();
  });
});
