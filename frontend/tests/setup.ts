import "@testing-library/jest-dom/vitest";
import { afterAll, afterEach, beforeAll } from "vitest";
import { cleanup } from "@testing-library/react";
import { server } from "./server";

// MSW node interceptor — every test declares its handlers via server.use(). The SPA always
// calls relative /api/v1/* paths (same-origin proxy in dev/preview/e2e), resolved here against
// the jsdom location. msw v3 renamed onUnhandledRequest → onUnhandledFrame.
beforeAll(() => server.listen({ onUnhandledFrame: "error" }));
// Vitest without globals:true does NOT auto-cleanup RTL renders — leaky trees across tests.
afterEach(() => {
  cleanup();
  server.resetHandlers();
  document.cookie.split(";").forEach((c) => {
    const name = c.split("=")[0].trim();
    if (name) document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
  });
});
afterAll(() => server.close());
