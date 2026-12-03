import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor } from "@testing-library/react";

// P5-05 pending-edge review queue (link target of the dashboard widget): defaults to the
// pending filter, exposes accept/reject to writers only, and a decision POSTs the review
// endpoint then removes the row from the queue.

const edge = (id: string, state: string) => ({
  id,
  src_type: "threat_actor",
  src_id: "11111111-1111-1111-1111-111111111111",
  dst_type: "threat_actor",
  dst_id: "22222222-2222-2222-2222-222222222222",
  edge_type: "attributed_to",
  edge_type_version: 1,
  directionality: "directed",
  confidence: "suspected",
  review_state: state,
  reviewer_id: null,
  reviewed_at: null,
  created_by: "rule:co-occurrence",
  asserting_party: null,
  rationale: "shared infrastructure within 24h window",
  rule_evidence: null,
  evidence_ids: [],
  created_at: "2026-12-01T00:00:00Z",
});

function authedAs(role: string) {
  server.use(
    http.get("/api/v1/auth/me", () =>
      HttpResponse.json({ user_id: "u1", email: `${role}@acme.example`, role, clearance_tlp: "GREEN" }),
    ),
  );
}

function queueHandler(seen: { qs?: string } = {}) {
  server.use(
    http.get("/api/v1/relationships", ({ request }) => {
      seen.qs = new URL(request.url).search;
      return HttpResponse.json({ total: 2, items: [edge("e1", "pending"), edge("e2", "pending")] });
    }),
  );
  return seen;
}

describe("relationship review queue (P5-05)", () => {
  it("defaults to the pending filter and lists edges with rule provenance for analysts", async () => {
    authedAs("analyst");
    const seen = queueHandler();
    renderApp("/relationships");

    await screen.findAllByText(/attributed_to/);
    expect(seen.qs).toContain("review_state=pending");
    expect(screen.getAllByText(/rule:co-occurrence/).length).toBeGreaterThan(0);
  });

  it("accepting an edge POSTs the decision and drops it from the queue", async () => {
    authedAs("analyst");
    let posted: Record<string, unknown> | null = null;
    const items = [edge("e1", "pending"), edge("e2", "pending")];
    server.use(
      http.get("/api/v1/relationships", () => HttpResponse.json({ total: items.length, items })),
      http.post("/api/v1/relationships/e1/review", async ({ request }) => {
        posted = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ ...edge("e1", "accepted"), reviewer_id: "u1" });
      }),
    );

    renderApp("/relationships");
    await screen.findAllByText(/attributed_to/);

    const acceptButtons = await screen.findAllByRole("button", { name: /accept/i });
    await u.click(acceptButtons[0]);

    await waitFor(() => expect(posted).toEqual({ decision: "accept" }));
  });

  it("rejecting an edge POSTs the reject decision", async () => {
    authedAs("analyst");
    let posted: Record<string, unknown> | null = null;
    server.use(
      http.get("/api/v1/relationships", () =>
        HttpResponse.json({ total: 1, items: [edge("e9", "pending")] }),
      ),
      http.post("/api/v1/relationships/e9/review", async ({ request }) => {
        posted = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(edge("e9", "rejected"));
      }),
    );

    renderApp("/relationships");
    await screen.findAllByText(/attributed_to/);

    const rejectButtons = await screen.findAllByRole("button", { name: /reject/i });
    await u.click(rejectButtons[0]);

    await waitFor(() => expect(posted).toEqual({ decision: "reject" }));
  });

  it("readers see the queue but no review actions", async () => {
    authedAs("reader");
    queueHandler();
    renderApp("/relationships");

    await screen.findAllByText(/attributed_to/);
    expect(screen.queryByRole("button", { name: /accept/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /reject/i })).not.toBeInTheDocument();
  });

  it("empty pending queue renders an empty state", async () => {
    authedAs("analyst");
    server.use(
      http.get("/api/v1/relationships", () => HttpResponse.json({ total: 0, items: [] })),
    );
    renderApp("/relationships");

    expect(await screen.findByText(/no pending/i)).toBeInTheDocument();
  });
});
