import { describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";

import { server } from "./server";
import { submitLogin } from "./utils";

describe("login page", () => {
  it("shows the API envelope message on bad credentials — never raw internals", async () => {
    server.use(
      http.post("/api/v1/auth/login", () =>
        HttpResponse.json(
          {
            error: {
              code: "authentication_required",
              message: "Invalid email or password.",
              details: { db_trace: "password_hash_compare_failed_row_42" },
            },
          },
          { status: 401 },
        ),
      ),
    );
    renderLogin();
    await submitLogin("user@acme.example", "wrong-password-1");

    expect(await screen.findByText("Invalid email or password.")).toBeInTheDocument();
    expect(screen.queryByText(/password_hash_compare_failed/)).not.toBeInTheDocument();
    // Still on the login form (no shell).
    expect(screen.getByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });

  it("shows a loading state while the request is pending, then lands in the shell", async () => {
    // No-op initialiser keeps the type callable (TS control-flow would otherwise narrow null).
    let resolveLogin: (v?: unknown) => void = () => {};
    server.use(
      http.post("/api/v1/auth/login", async () => {
        await new Promise((r) => (resolveLogin = r));
        return HttpResponse.json({ user_id: "u1", email: "a@acme.example", role: "admin", clearance_tlp: "GREEN" });
      }),
      http.get("/api/v1/auth/me", () =>
        HttpResponse.json({ user_id: "u1", email: "a@acme.example", role: "admin", clearance_tlp: "GREEN" }),
      ),
    );
    renderLogin();
    await submitLogin("admin@acme.example", "correct-password-1");

    expect(await screen.findByRole("button", { name: /signing in/i })).toBeDisabled();
    resolveLogin();

    // Authenticated shell reached.
    expect(await screen.findByRole("heading", { name: /threat actor platform/i })).toBeInTheDocument();
  });
});

import { render } from "@testing-library/react";
import { App } from "../src/App";
function renderLogin() {
  return render(<App initialEntries={["/login"]} />);
}
