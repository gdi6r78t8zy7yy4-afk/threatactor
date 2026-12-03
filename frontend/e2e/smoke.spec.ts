import { expect, test } from "@playwright/test";

// Live-stack smoke (P1-06): built SPA on :4173 with same-origin /api proxy to the real FastAPI
// service. Users seeded by global-setup; no mocks anywhere in this suite.
const PW = process.env.E2E_PASSWORD;
if (!PW) throw new Error("E2E_PASSWORD missing — specs must run through e2e/global-setup.ts");

async function login(page: import("@playwright/test").Page, email: string, password: string) {
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: /sign in/i }).click();
}

test("unauthenticated visit redirects to login", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
});

test("wrong credentials show the API envelope message, stay on login", async ({ page }) => {
  await page.goto("/login");
  await login(page, "seed-admin@acme.example", "definitely-wrong-1");
  await expect(page.getByText("Invalid email or password.")).toBeVisible();
  await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
});

test("admin login lands in shell, sees admin action, signs out cleanly", async ({ page }) => {
  await page.goto("/login");
  await login(page, "seed-admin@acme.example", PW);

  await expect(
    page.getByRole("heading", { name: /threat actor platform/i }),
  ).toBeVisible();
  // Email renders in both nav and dashboard — scope to nav for strict mode.
  await expect(page.getByRole("navigation").getByText("seed-admin@acme.example")).toBeVisible();

  // Admin-only action visible and functional (real GET /api/v1/api-tokens).
  const link = page.getByRole("link", { name: /api tokens/i });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page.getByText(/no api tokens yet|list-probe/i)).toBeVisible();

  // Lands back on the dashboard grid — P5-05 replaced the old session-summary card, so
  // "principal visible" is proven by the nav email above plus the board rendering here.
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /^dashboard$/i })).toBeVisible();

  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();

  // Cookie session is gone — deep link bounces back to login.
  await page.goto("/admin/tokens");
  await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
});

test("reader login sees no admin actions", async ({ page }) => {
  await page.goto("/login");
  await login(page, "seed-reader@acme.example", PW);
  await expect(
    page.getByRole("heading", { name: /threat actor platform/i }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: /api tokens/i })).not.toBeVisible();

  // Defense in depth: direct URL as reader → permission-denied view, not a crash.
  await page.goto("/admin/tokens");
  await expect(page.getByText(/permission denied/i)).toBeVisible();
});
