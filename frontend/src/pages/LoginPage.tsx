import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { apiJson, type Principal } from "../api/client";
import { ErrorView } from "../components/StateViews";

export function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const navigate = useNavigate();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setPending(true);
    setError(null);
    try {
      await apiJson<Principal>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      // RRv7 navigate returns a promise (data-router scroll restoration); nothing to await here.
      void navigate("/", { replace: true }); // shell bootstrap re-reads /me via the cookie session
    } catch (err) {
      setError(err);
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="mx-auto mt-24 max-w-sm space-y-4">
      <h1 className="text-2xl font-semibold text-slate-100">Sign in</h1>
      <form onSubmit={(e) => void onSubmit(e)} className="space-y-3" noValidate>
        <label className="block">
          <span className="mb-1 block text-sm text-slate-300">Email</span>
          <input
            type="email"
            name="email"
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-900 px-3 py-2 text-slate-100"
            required
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-sm text-slate-300">Password</span>
          <input
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-900 px-3 py-2 text-slate-100"
            required
          />
        </label>
        <button
          type="submit"
          disabled={pending}
          className="w-full rounded bg-sky-600 px-3 py-2 font-medium text-white hover:bg-sky-500 disabled:opacity-60"
        >
          {pending ? "Signing in…" : "Sign in"}
        </button>
      </form>
      {error !== null && <ErrorView error={error} />}
    </main>
  );
}
