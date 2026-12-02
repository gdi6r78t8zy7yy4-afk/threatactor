/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const API_TARGET = process.env.VITE_API_TARGET ?? "http://127.0.0.1:8000";

// /api is proxied in dev AND preview so the SPA is always same-origin with the API —
// cookies (SameSite=Strict) and CSRF double-submit work without any CORS surface.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: { "/api": API_TARGET } },
  preview: { port: 4173, proxy: { "/api": API_TARGET } },
  test: {
    environment: "jsdom",
    setupFiles: ["./tests/setup.ts"],
    css: false,
    // Playwright specs live in e2e/ and must NOT be collected by vitest (*.spec.ts matches defaults).
    exclude: ["**/node_modules/**", "**/dist/**", "e2e/**"],
    coverage: {
      provider: "v8",
      // P1-07 floor applies to logic modules (API client, auth/session store); UI components
      // are covered behaviourally through the full-app RTL tests but not floored per-module.
      include: ["src/api/**", "src/auth/**"],
      reporter: ["text", "json-summary"],
    },
  },
});
