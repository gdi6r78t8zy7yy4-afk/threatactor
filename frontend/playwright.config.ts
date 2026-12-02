import { defineConfig, devices } from "@playwright/test";

// Smoke runs against the REAL compose stack (api on :8000) with a built SPA served by
// `vite preview` — same-origin /api proxy, no mocks. Requires seeded users (app.cli seed-users).
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  reporter: [["list"]],
  globalSetup: "./e2e/global-setup.ts",
  use: { baseURL: "http://localhost:4173", trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "npm run build && npm run preview",
    url: "http://localhost:4173",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
});
