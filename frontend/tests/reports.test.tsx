import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { renderApp, u } from "./utils";
import { screen, waitFor, within } from "@testing-library/react";

// P6-06 report list + builder UI contract (red-first): list with type/status filters wired to
// the API, builder with section kind selector and reference picker resolving entity labels via
// the actors API, TLP selector capped by the user's clearance display, publish action on drafts.

const me = (clearance: string) => ({
  user_id: "u1", email: `analyst@acme.example`, role: "analyst", clearance_tlp: clearance,
});

function authed(clearance = "AMBER") {
  server.use(http.get("/api/v1/auth/me", () => HttpResponse.json(me(clearance))));
}

const REPORTS = [
  {
    id: "rp-1", title: "APT26 Weekly", report_type: "operational", tlp: "AMBER", status: "draft",
    sections: [], created_by: null, published_at: null,
    created_at: "2026-12-01T10:00:00Z", updated_at: "2026-12-01T10:00:00Z",
  },
  {
    id: "rp-2", title: "Quarterly Strategic", report_type: "strategic", tlp: "CLEAR", status: "published",
    sections: [], created_by: null, published_at: "2026-11-30T09:00:00Z",
    created_at: "2026-11-30T08:00:00Z", updated_at: "2026-11-30T09:00:00Z",
  },
];

function listHandler(calls: URL[]) {
  server.use(
    http.get("/api/v1/reports", ({ request }) => {
      calls.push(new URL(request.url));
      return HttpResponse.json({ total: REPORTS.length, items: REPORTS });
    }),
  );
}

describe("reports list (P6-06)", () => {
  it("renders rows with type/status/TLP and wires filters to the API", async () => {
    const calls: URL[] = [];
    authed();
    listHandler(calls);
    renderApp("/reports");

    await screen.findByText("APT26 Weekly");
    expect(screen.getByText("Quarterly Strategic")).toBeInTheDocument();

    const statusFilter = await screen.findByLabelText("Status filter");
    await u.selectOptions(statusFilter, "published");
    await waitFor(() =>
      expect(calls.some((c) => c.searchParams.get("status") === "published")).toBe(true),
    );

    const typeFilter = await screen.findByLabelText("Report type filter");
    await u.selectOptions(typeFilter, "strategic");
    await waitFor(() =>
      expect(
        calls.some((c) => c.searchParams.get("report_type") === "strategic"
          && c.searchParams.get("status") === "published"),
      ),
    );
  });

  it("publishes a draft row via the API", async () => {
    let publishedId: string | null = null;
    authed();
    listHandler([]);
    server.use(
      http.post("/api/v1/reports/:id/publish", ({ params }) => {
        publishedId = String(params.id);
        return HttpResponse.json({ ...REPORTS[0], status: "published" });
      }),
    );
    renderApp("/reports");

    const btn = await screen.findByRole("button", { name: /publish apt26 weekly/i });
    await u.click(btn);
    await waitFor(() => expect(publishedId).toBe("rp-1"));
  });
});

describe("report builder (P6-06)", () => {
  it("caps the TLP selector at the user's clearance display", async () => {
    authed("GREEN");
    listHandler([]);
    renderApp("/reports");

    await u.click(await screen.findByRole("button", { name: /new report/i }));
    const tlp = await screen.findByLabelText("TLP marking");
    expect(within(tlp).getByRole("option", { name: "RED" })).toBeDisabled();
    expect(within(tlp).getByRole("option", { name: "AMBER" })).toBeDisabled();
    expect(within(tlp).getByRole("option", { name: "GREEN" })).toBeEnabled();
  });

  it("creates a report with section kind and resolved reference", async () => {
    let createdBody: Record<string, unknown> | null = null;
    authed("AMBER");
    listHandler([]);
    server.use(
      http.get("/api/v1/actors/:id", ({ params }) =>
        HttpResponse.json({ id: String(params.id), name: "Cobalt Spider" }),
      ),
      http.post("/api/v1/reports", async ({ request }) => {
        createdBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json(
          { ...REPORTS[0], id: "rp-9", title: "Fresh Report", status: "draft" },
          { status: 201 },
        );
      }),
    );
    renderApp("/reports");

    await u.click(await screen.findByRole("button", { name: /new report/i }));
    await u.type(await screen.findByLabelText("Title"), "Fresh Report");

    const kind = await screen.findByLabelText("Section kind");
    expect(within(kind).getByRole("option", { name: /hypothesis/i })).toBeInTheDocument();
    await u.selectOptions(kind, "hypothesis");

    // Reference picker resolves the entity label through the actors API.
    await u.type(await screen.findByLabelText("Reference entity id"), "a1111111-1111-1111-1111-111111111111");
    await u.click(screen.getByRole("button", { name: /resolve reference/i }));
    expect(await screen.findByText(/Cobalt Spider/)).toBeInTheDocument();

    await u.click(screen.getByRole("button", { name: /^create report$/i }));
    await waitFor(() => expect(createdBody).not.toBeNull());
    const body = createdBody as unknown as {
      title: string; sections: { kind: string; references: unknown[] }[];
    };
    expect(body.title).toBe("Fresh Report");
    expect(body.sections[0].kind).toBe("hypothesis");
    expect(body.sections[0].references).toEqual([
      { entity_type: "threat_actor", entity_id: "a1111111-1111-1111-1111-111111111111" },
    ]);
  });
});
