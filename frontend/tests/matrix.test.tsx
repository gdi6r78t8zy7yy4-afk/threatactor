import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, within } from "@testing-library/react";

// P5-07 ATT&CK matrix view (red-first): the Techniques tab gains a matrix rendering whose cells
// encode PROVENANCE CHANNELS (observed / inferred) — deliberately NOT the confidence ramp used
// by the relationship canvas. Clicking a cell drills down to that technique's mapping details.

const A = "aaaaaaaa-0000-0000-0000-000000000001";

function authed() {
  server.use(
    http.get("/api/v1/auth/me", () =>
      HttpResponse.json({ user_id: "u1", email: "analyst@acme.example", role: "analyst", clearance_tlp: "GREEN" }),
    ),
  );
}

function baseHandlers() {
  server.use(
    http.get(`/api/v1/actors/${A}`, () =>
      HttpResponse.json({
        id: A, name: "Matrix Actor", description: null, is_active: true,
        created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
        aliases: [], external_ids: [], motivations: [], targets: [], capabilities: [],
      }),
    ),
    http.get(`/api/v1/actors/${A}/technique-mappings`, () =>
      HttpResponse.json({
        total: 2,
        items: [
          { id: "m1", actor_id: A, technique_id: "T1566.001", technique_name: "Spearphishing Attachment", matrix: "enterprise", tactic: "initial-access", inference_basis: "analyst", author_id: null, first_seen: "2026-01-02T00:00:00Z", last_seen: null, stale: false, evidence_ids: ["e1"] },
          { id: "m2", actor_id: A, technique_id: "T1566.001", technique_name: "Spearphishing Attachment", matrix: "enterprise", tactic: "initial-access", inference_basis: "source-asserted", author_id: null, first_seen: null, last_seen: null, stale: true, evidence_ids: [] },
        ],
      }),
    ),
    http.get(`/api/v1/actors/${A}/attack-matrix`, () =>
      HttpResponse.json({
        actor_id: A,
        tactics: [
          {
            tactic: "initial-access",
            techniques: [
              { technique_id: "T1566.001", technique_name: "Spearphishing Attachment", channels: ["observed", "inferred"], mapping_count: 2, deprecated: false },
              { technique_id: "T1078", technique_name: "Valid Accounts", channels: ["inferred"], mapping_count: 1, deprecated: false },
            ],
          },
        ],
      }),
    ),
  );
}

async function openMatrix() {
  renderApp(`/actors/${A}`);
  await u.click(await screen.findByRole("tab", { name: "Techniques" }));
  await u.click(await screen.findByRole("button", { name: /show matrix/i }));
}

describe("ATT&CK matrix view (P5-07)", () => {
  it("renders tactic columns with channel badges — provenance, not confidence", async () => {
    authed();
    baseHandlers();
    await openMatrix();

    const grid = await screen.findByRole("region", { name: /attack matrix/i });
    expect(within(grid).getByText("Spearphishing Attachment")).toBeInTheDocument();
    expect(within(grid).getByText("Valid Accounts")).toBeInTheDocument();

    // Two-channel encoding is explicit text, never colour-only…
    const cell = within(grid).getByRole("button", { name: /spearphishing attachment/i });
    expect(within(cell).getByText("observed")).toBeInTheDocument();
    expect(within(cell).getByText("inferred")).toBeInTheDocument();
    // …and the matrix never speaks of confidence tiers (that channel belongs to edges).
    expect(within(grid).queryByText(/confirmed|suspected/i)).not.toBeInTheDocument();
  });

  it("clicking a cell drills down to that technique's mapping details", async () => {
    authed();
    baseHandlers();
    await openMatrix();

    const grid = await screen.findByRole("region", { name: /attack matrix/i });
    await u.click(within(grid).getByRole("button", { name: /spearphishing attachment/i }));

    const panel = await screen.findByRole("region", { name: /mapping details/i });
    // Both mappings for T1566.001, each with its basis stated; the other technique's is absent.
    expect(within(panel).getAllByText(/source-asserted/).length).toBeGreaterThan(0);
    expect(within(panel).getByText(/stale/i)).toBeInTheDocument();
    expect(within(panel).queryByText("Valid Accounts")).not.toBeInTheDocument();
  });

  it("empty matrix renders an empty state", async () => {
    authed();
    baseHandlers();
    server.use(
      http.get(`/api/v1/actors/${A}/attack-matrix`, () =>
        HttpResponse.json({ actor_id: A, tactics: [] }),
      ),
    );

    renderApp(`/actors/${A}`);
    await u.click(await screen.findByRole("tab", { name: "Techniques" }));
    await u.click(await screen.findByRole("button", { name: /show matrix/i }));
    expect(await screen.findByText(/no technique mappings in the matrix/i)).toBeInTheDocument();
  });
});
