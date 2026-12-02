import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { App } from "../src/App";

// Full-app render through the real router (MemoryRouter branch) + QueryClientProvider.
export function renderApp(route: string): ReturnType<typeof render> {
  return render(<App initialEntries={[route]} />);
}

export const u = userEvent.setup({ advanceTimers: (ms) => new Promise((r) => setTimeout(r, ms)) });

async function poll<T>(fn: () => T | null): Promise<T> {
  // waitFor-style poll so pending Suspense/route swaps don't race the query.
  for (let i = 0; i < 50; i++) {
    const el = fn();
    if (el) return el;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error("element never appeared");
}

// Label-based lookup: <input type="password"> has no implicit ARIA role RTL can query by,
// so both login fields are addressed through their wrapping <label> text.
async function labeled(name: string): Promise<HTMLElement> {
  return poll(() => screen.queryByLabelText(name));
}

export async function submitLogin(email: string, password: string): Promise<void> {
  // user-event v14 has no fill() — clear+type is the equivalent for controlled inputs.
  const emailEl = await labeled("Email");
  await u.clear(emailEl);
  await u.type(emailEl, email);
  const pwEl = await labeled("Password");
  await u.clear(pwEl);
  await u.type(pwEl, password);

  const btn = await poll(() => screen.queryByRole("button", { name: /sign in/i }));
  await u.click(btn);
}
