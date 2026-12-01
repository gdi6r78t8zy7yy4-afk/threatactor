import type { ReactElement } from "react";
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { App } from "../src/App";

// Full-app render through the real router (MemoryRouter branch) + QueryClientProvider.
export function renderApp(route: string): ReturnType<typeof render> {
  return render(<App initialEntries={[route]} />);
}

export const u = userEvent.setup({ advanceTimers: (ms) => new Promise((r) => setTimeout(r, ms)) });

export function fillLogin(email: string, password: string): Promise<void> {
  return (async () => {
    await u.fill(await screenGet("textbox", "Email"), email);
    await u.fill(await screenGet("passwordbox", "Password"), password);
  })();
}

import { screen } from "@testing-library/react";
async function screenGet(role: Parameters<typeof screen.getByRole>[0], name: string) {
  // waitFor-style poll so pending Suspense/route swaps don't race the query.
  for (let i = 0; i < 50; i++) {
    const el = screen.queryByRole(role, { name });
    if (el) return el;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`role=${role} name=${name} never appeared`);
}

export async function submitLogin(email: string, password: string): Promise<void> {
  await fillLogin(email, password);
  const btn = await screenGet("button", /sign in/i);
  await u.click(btn);
}
