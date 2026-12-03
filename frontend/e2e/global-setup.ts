import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";

// Dev-stack e2e prerequisites, run inside the running compose stack (api container has the app
// code + DATABASE_URL/REDIS_URL). Requires `docker compose up -d` with an api image built from
// current source. Password is dev-only and never logged.
const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
// KI-010: random per-run password — no committed default anywhere. Exposed to specs via
// process.env (workers inherit the env globalSetup runs in).
const E2E_PASSWORD = process.env.E2E_PASSWORD ?? randomBytes(18).toString("base64url");
process.env.E2E_PASSWORD = E2E_PASSWORD;

function composeExec(args: string[], env: Record<string, string> = {}): string {
  return execFileSync("docker", ["compose", "exec", "-T", ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env: { ...process.env, ...env },
    maxBuffer: 10 * 1024 * 1024,
  });
}

// (Playwright accepts a synchronous globalSetup; everything here is execFileSync.)
export default function globalSetup(): void {
  // 1) Remove previous seed users (and their dependent rows) so logins are deterministic.
  composeExec([
    "api",
    "python",
    "-c",
    `import asyncio, os
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
async def main():
    e = create_async_engine(os.environ["DATABASE_URL"])
    async with e.begin() as c:
        await c.execute(text("DELETE FROM api_tokens WHERE created_by IN"
            " (SELECT id FROM users WHERE email LIKE 'seed-%@acme.example')"))
        await c.execute(text("DELETE FROM refresh_token_families WHERE user_id IN"
            " (SELECT id FROM users WHERE email LIKE 'seed-%@acme.example')"))
        await c.execute(text("DELETE FROM users WHERE email LIKE 'seed-%@acme.example'"))
    await e.dispose()
asyncio.run(main())`,
  ]);

  // 2) Flush auth rate-limit counters so repeated runs don't trip the login limiter.
  composeExec([
    "api",
    "python",
    "-c",
    `import asyncio
from app.core.config import get_settings
from redis.asyncio import Redis
async def main():
    r = Redis.from_url(get_settings().redis_url)
    for pat in ("login:rl:*", "refresh:rl:*"):
        async for key in r.scan_iter(pat):
            await r.delete(key)
    await r.aclose()
asyncio.run(main())`,
  ]);

  // 3) Seed one user per role (password force-set on re-seed). NOTE: `docker compose exec -T
  // -e VAR` (no =value) forwards the caller's env value into the container without exposing it
  // in process argv; plain env merging would NOT reach the container.
  const out = composeExec(["-e", "SEED_PASSWORD", "api", "python", "-m", "app.cli", "seed-users"], {
    SEED_PASSWORD: E2E_PASSWORD,
  });
  if (!out.includes("password=from SEED_PASSWORD env")) throw new Error(`seed failed: ${out}`);
}
