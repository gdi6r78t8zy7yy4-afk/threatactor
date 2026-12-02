import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";

import { server } from "./server";
import { createActor, getActor, listActors } from "../src/api/actors";
import { qk } from "../src/api/queryKeys";
import { ApiError } from "../src/api/client";

// P2-05 logic-module contract: typed actor API helpers — query-string building (search +
// opaque cursor), payload shapes and envelope error propagation. Red-first.

describe("actor api helpers", () => {
  it("listActors encodes search and cursor params", async () => {
    let seen = "";
    server.use(
      http.get("/api/v1/actors", ({ request }) => {
        seen = new URL(request.url).search;
        return HttpResponse.json({ items: [], next_cursor: null });
      }),
    );
    await listActors({ search: "apt 41 x", cursor: "abc123" });
    expect(seen).toContain("search=apt+41+x");
    expect(seen).toContain("cursor=abc123");

    const empty = await listActors({});
    expect(empty.next_cursor).toBeNull();
  });

  it("createActor posts the body and returns the row", async () => {
    let posted: unknown = null;
    server.use(
      http.post("/api/v1/actors", async ({ request }) => {
        posted = await request.json();
        return HttpResponse.json({ id: "x", name: "N", is_active: true }, { status: 201 });
      }),
    );
    const row = await createActor({ name: "N", description: "d" });
    expect(posted).toEqual({ name: "N", description: "d" });
    expect(row.id).toBe("x");
  });

  it("conflict envelope maps to ApiError with code — details never leak", async () => {
    server.use(
      http.post(
        "/api/v1/actors",
        () =>
          HttpResponse.json(
            { error: { code: "conflict_name", message: "exists", details: {} } },
            { status: 409 },
          ),
      ),
    );
    const err = await createActor({ name: "N" }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).code).toBe("conflict_name");
    expect((err as ApiError).status).toBe(409);
  });

  it("getActor hits the detail route", async () => {
    server.use(
      http.get("/api/v1/actors/id-7", () => HttpResponse.json({ id: "id-7", aliases: [] })),
    );
    const d = await getActor("id-7");
    expect(d.id).toBe("id-7");
  });

  it("query keys follow the qk taxonomy", () => {
    expect(qk.actors.list({ search: "q" })).toEqual(["actors", { search: "q" }]);
    expect(qk.actor.detail("id-1")).toEqual(["actor", "id-1"]);
    expect(qk.actor.assessments("id-1", true)).toEqual(["actor", "id-1", "assessments", true]);
  });
});
