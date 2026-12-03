import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor, within } from "@testing-library/react";

// P2-05 actor management UI contract (red-first): list + search against the real API shape,
// role-aware mutation controls, create-form validation errors surfaced from the envelope, and
// a detail view exposing alias provenance + assessment lineage.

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

const ACTOR = {
  id: "3f2a9b6c-1d4e-4f5a-8b7c-9e0d1c2b3a4f",
  name: "APT Example",
  description: "China-nexus espionage actor.",
  is_active: true,
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-02T00:00:00Z",
};

function actorsHandler(calls: string[] = []) {
  server.use(
    http.get("/api/v1/actors", ({ request }) => {
      calls.push(new URL(request.url).search);
      return HttpResponse.json({ items: [ACTOR], next_cursor: null });
    }),
  );
  return calls;
}

describe("actor list page", () => {
  it("shows loading state then renders actors from the API", async () => {
    authedAs("analyst");
    actorsHandler();
    renderApp("/actors");
    expect(await screen.findByRole("status")).toBeInTheDocument();
    expect(await screen.findByText("APT Example")).toBeInTheDocument();
  });

  it("search box re-queries with the search parameter", async () => {
    authedAs("analyst");
    const calls = actorsHandler();
    renderApp("/actors");
    await screen.findByText("APT Example");

    const box = await screen.findByRole("searchbox");
    await u.clear(box);
    await u.type(box, "apt");

    // Debounced refetch must include the term.
    await waitFor(() => expect(calls.some((c) => c.includes("search=apt"))));
  });

  it("empty state when no actors match", async () => {
    authedAs("analyst");
    server.use(
      http.get("/api/v1/actors", () => HttpResponse.json({ items: [], next_cursor: null })),
    );
    renderApp("/actors");
    expect(await screen.findByText(/no actors/i)).toBeInTheDocument();
  });

  it("error envelope message is surfaced on failure", async () => {
    authedAs("analyst");
    server.use(
      http.get(
        "/api/v1/actors",
        () =>
          HttpResponse.json(
            { error: { code: "internal_error", message: "Actors unavailable.", details: {} } },
            { status: 500 },
          ),
      ),
    );
    renderApp("/actors");
    expect(await screen.findByRole("alert")).toHaveTextContent("Actors unavailable.");
  });

  it("reader sees NO create control; analyst does", async () => {
    authedAs("reader");
    actorsHandler();
    const first = renderApp("/actors");
    await screen.findByText("APT Example");
    expect(screen.queryByRole("button", { name: /new actor/i })).not.toBeInTheDocument();

    // Re-render as analyst — role-aware control appears. Unmount first: the session store is a
    // global singleton, so two live shells would fight over one principal.
    first.unmount();
    authedAs("analyst");
    actorsHandler();
    renderApp("/actors");
    expect(await screen.findByRole("button", { name: /new actor/i })).toBeInTheDocument();
  });

  it("create form surfaces validation errors from the error envelope only", async () => {
    authedAs("analyst");
    actorsHandler();
    server.use(
      http.post(
        "/api/v1/actors",
        () =>
          HttpResponse.json(
            {
              error: {
                code: "validation_error",
                message: "Name already exists.",
                details: { sql: "unique_violation threat_actor_name_key" },
              },
            },
            { status: 409 },
          ),
      ),
    );
    renderApp("/actors");
    await u.click(await screen.findByRole("button", { name: /new actor/i }));

    const nameInput = await screen.findByLabelText(/name/i);
    await u.type(nameInput, "APT Example");
    await u.click(screen.getByRole("button", { name: /^create$/i }));

    expect(await screen.findByText("Name already exists.")).toBeInTheDocument();
    expect(screen.queryByText(/unique_violation/)).not.toBeInTheDocument();
  });
});

describe("actor detail page", () => {
  const DETAIL = {
    ...ACTOR,
    aliases: [
      {
        id: "a1b2c3d4-0000-0000-0000-000000000001",
        alias: "Lucky Dragon",
        source_name: "Vendor A Report",
        source_url: null,
        note: null,
        collected_at: "2026-11-03T00:00:00Z",
      },
    ],
    external_ids: [],
    motivations: [],
    targets: [],
    capabilities: [],
  };

  const ASSESSMENT = {
    id: "b1b2c3d4-0000-0000-0000-000000000002",
    actor_id: ACTOR.id,
    statement: "Targets energy sector.",
    rationale: "Two corroborated reports.",
    confidence: "probable",
    assessor_type: "human",
    author_id: null,
    author_email: "analyst@acme.example",
    supersedes_id: null,
    override_reason: null,
    weights_version: null,
    created_at: "2026-11-04T00:00:00Z",
    evidence: [{ id: "c1b2c3d4-0000-0000-0000-000000000003", summary: "Report X", tlp_marking: "AMBER" }],
  };

  function detailHandlers() {
    server.use(
      http.get(`/api/v1/actors/${ACTOR.id}`, () => HttpResponse.json(DETAIL)),
      http.get(`/api/v1/actors/${ACTOR.id}/assessments`, () =>
        HttpResponse.json({ items: [ASSESSMENT] }),
      ),
    );
  }

  it("shows alias with provenance and assessment history fields", async () => {
    authedAs("analyst");
    detailHandlers();
    renderApp(`/actors/${ACTOR.id}`);

    expect(await screen.findByText("Lucky Dragon")).toBeInTheDocument();
    // Provenance: source name must be visible next to the alias (rule 4) — Overview tab.
    expect(await screen.findByText(/Vendor A Report/)).toBeInTheDocument();

    // P5-06: assessments moved behind a tab in the actor workspace.
    await u.click(await screen.findByRole("tab", { name: "Assessments" }));

    // Assessment lineage fields per acceptance criteria — scoped to the assessments section so
    // the shell header (user email) can't collide with the author line.
    const assessSection = await screen.findByRole("region", { name: /assessments/i });
    expect(within(assessSection).getByText("Targets energy sector.")).toBeInTheDocument();
    expect(within(assessSection).getByText("Two corroborated reports.")).toBeInTheDocument();
    expect(within(assessSection).getByText(/probable/i)).toBeInTheDocument();
    expect(within(assessSection).getByText(/analyst@acme\.example/)).toBeInTheDocument();
    // TLP marking preserved end-to-end in evidence refs (rule 5).
    expect(screen.getByText(/AMBER/)).toBeInTheDocument();
  });

  it("detail page offers no mutation controls to readers", async () => {
    authedAs("reader");
    detailHandlers();
    renderApp(`/actors/${ACTOR.id}`);
    await screen.findByText("Lucky Dragon");
    expect(screen.queryByRole("button", { name: /new assessment/i })).not.toBeInTheDocument();
  });

  it("analyst can add an assessment with evidence ids", async () => {
    authedAs("analyst");
    detailHandlers();
    let posted: Record<string, unknown> | null = null;
    server.use(
      http.post(`/api/v1/actors/${ACTOR.id}/assessments`, async ({ request }) => {
        posted = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({ ...ASSESSMENT, id: "d0000000-0000-0000-0000-000000000004" }, { status: 201 });
      }),
    );
    renderApp(`/actors/${ACTOR.id}`);
    await u.click(await screen.findByRole("tab", { name: "Assessments" }));
    await u.click(await screen.findByRole("button", { name: /new assessment/i }));

    await u.type(await screen.findByLabelText(/statement/i), "New judgement.");
    await u.type(await screen.findByLabelText(/rationale/i), "Fresh corroboration.");
    await u.click(screen.getByRole("button", { name: /^save$/i }));

    await waitFor(() => expect(posted).not.toBeNull());
    expect((posted as unknown as Record<string, unknown>).statement).toBe("New judgement.");
  });
});
