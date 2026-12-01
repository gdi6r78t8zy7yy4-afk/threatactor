import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";

import { server } from "./server";
import { renderApp } from "./utils";

const ADMIN = { user_id: "u1", email: "a@acme.example", role: "admin", clearance_tlp: "GREEN" };

describe("session bootstrap (protected route)", () => {
  it("no session at all -> redirected to login", async () => {
    server.use(
      http.get("/api/v1/auth/me", () =>
        HttpResponse.json({ error: { code: "authentication_required", message: "x", details: {} } }, { status: 401 }),
      ),
      http.post("/api/v1/auth/refresh", () =>
        HttpResponse.json({ error: { code: "authentication_required", message: "x", details: {} } }, { status: 401 }),
      ),
    );
    renderApp("/");
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });

  it("expired access token -> ONE transparent refresh + retry, lands in shell", async () => {
    let meCalls = 0;
    let refreshCalls = 0;
    let fresh = false;
    server.use(
      http.get("/api/v1/auth/me", () => {
        meCalls += 1;
        if (!fresh) {
          return HttpResponse.json({ error: { code: "authentication_required", message: "expired", details: {} } }, { status: 401 });
        }
        return HttpResponse.json(ADMIN);
      }),
      http.post("/api/v1/auth/refresh", () => {
        refreshCalls += 1;
        fresh = true;
        return HttpResponse.json(ADMIN);
      }),
    );
    renderApp("/");
    expect(await screen.findByRole("heading", { name: /threat actor platform/i })).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50)); // let any stray refreshes happen
    expect(refreshCalls).toBe(1);
    expect(meCalls).toBeGreaterThanOrEqual(2);
  });

  it("revoked family (refresh rejected) -> back to login", async () => {
    server.use(
      http.get("/api/v1/auth/me", () =>
        HttpResponse.json({ error: { code: "authentication_required", message: "x", details: {} } }, { status: 401 }),
      ),
      http.post("/api/v1/auth/refresh", () =>
        HttpResponse.json({ error: { code: "authentication_required", message: "Invalid refresh token.", details: {} } }, { status: 401 }),
      ),
    );
    renderApp("/");
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });
});
