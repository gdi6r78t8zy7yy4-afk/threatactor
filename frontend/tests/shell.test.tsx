import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";

import { server } from "./server";
import { renderApp } from "./utils";

const me = (role: string) => ({ user_id: "u1", email: `${role}@acme.example`, role, clearance_tlp: "GREEN" });

function authedAs(role: string) {
  server.use(
    http.get("/api/v1/auth/me", () => HttpResponse.json(me(role))),
    http.post("/api/v1/auth/refresh", () =>
      HttpResponse.json({ error: { code: "authentication_required", message: "no session", details: {} } }, { status: 401 }),
    ),
  );
}

describe("role-aware shell", () => {
  it("admin sees the API Tokens admin action", async () => {
    authedAs("admin");
    renderApp("/");
    expect(await screen.findByRole("link", { name: /api tokens/i })).toBeInTheDocument();
  });

  it("reader sees NO admin actions", async () => {
    authedAs("reader");
    renderApp("/");
    await screen.findByRole("heading", { name: /threat actor platform/i });
    expect(screen.queryByRole("link", { name: /api tokens/i })).not.toBeInTheDocument();
  });

  it("analyst sees NO admin actions either", async () => {
    authedAs("analyst");
    renderApp("/");
    await screen.findByRole("heading", { name: /threat actor platform/i });
    expect(screen.queryByRole("link", { name: /api tokens/i })).not.toBeInTheDocument();
  });

  it("direct navigation to admin route as analyst -> permission-denied view (403 rendered)", async () => {
    authedAs("analyst");
    server.use(
      http.get("/api/v1/api-tokens", () =>
        HttpResponse.json({ error: { code: "permission_denied", message: "You do not have permission to perform this action.", details: {} } }, { status: 403 }),
      ),
    );
    renderApp("/admin/tokens");
    expect(await screen.findByText(/permission denied/i)).toBeInTheDocument();
    expect(screen.getByText("You do not have permission to perform this action.")).toBeInTheDocument();
  });

  it("tokens page loading / empty / error states (MSW fixtures)", async () => {
    authedAs("admin");
    let resolveList: (v?: unknown) => void = () => {};
    server.use(
      http.get("/api/v1/api-tokens", async () => {
        await new Promise((r) => (resolveList = r));
        return HttpResponse.json([]);
      }),
    );
    renderApp("/admin/tokens");
    // Must await the TOKENS panel's own loading text — generic /loading/i matches the shell's
    // "Loading session…" before the list request has even started.
    expect(await screen.findByText("Loading tokens…")).toBeInTheDocument();
    resolveList();
    expect(await screen.findByText(/no api tokens yet/i)).toBeInTheDocument();

    // Error state on a fresh mount.
    server.resetHandlers();
    authedAs("admin");
    server.use(
      http.get("/api/v1/api-tokens", () =>
        HttpResponse.json({ error: { code: "internal_error", message: "An internal error occurred.", details: {} } }, { status: 500 }),
      ),
    );
    renderApp("/admin/tokens");
    expect(await screen.findByText("An internal error occurred.")).toBeInTheDocument();
  });
});

describe("query key taxonomy (ARCH §5)", () => {
  it("keys are hierarchical arrays rooted at the resource name", async () => {
    const { qk } = await import("../src/api/queryKeys");
    expect(qk.auth.me).toEqual(["auth", "me"]);
    expect(qk.apiTokens.all).toEqual(["api-tokens"]);
    expect(qk.health.readyz).toEqual(["health", "readyz"]);
  });
});
