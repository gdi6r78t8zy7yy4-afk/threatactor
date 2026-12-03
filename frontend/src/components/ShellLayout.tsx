/**
 * Authenticated shell. Bootstrap contract (tested in tests/bootstrap.test.tsx):
 * unauthenticated → redirect to /login; expired access token → the API client performs ONE
 * transparent refresh + retry before we give up; revoked family → back to login.
 */

import { useEffect } from "react";
import { Link, Navigate, Outlet, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";

import { apiJson, type Principal } from "../api/client";
import { qk } from "../api/queryKeys";
import { useSession } from "../auth/session";
import { LoadingView } from "./StateViews";

export function ShellLayout() {
  const setPrincipal = useSession((s) => s.setPrincipal);
  const clear = useSession((s) => s.clear);
  const navigate = useNavigate();

  const me = useQuery({
    queryKey: qk.auth.me,
    queryFn: () => apiJson<Principal>("/api/v1/auth/me"),
    staleTime: 60_000,
    retry: false,
  });

  useEffect(() => {
    if (me.data) setPrincipal(me.data);
  }, [me.data, setPrincipal]);

  if (me.isPending) return <LoadingView label="Loading session…" />;
  // Render from query data, not the store mirror — the store is updated by an effect and would
  // flash a redirect on the first successful render. Store remains for other components.
  if (me.error || !me.data) return <Navigate to="/login" replace />;

  async function onLogout() {
    try {
      await apiJson("/api/v1/auth/logout", { method: "POST" });
    } finally {
      clear();
      // RRv7 navigate returns a promise (data-router scroll restoration); nothing to await here.
      void navigate("/login", { replace: true });
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 px-6 py-4">
        <div className="mx-auto flex max-w-5xl items-center justify-between">
          <h1 className="text-xl font-semibold">Threat Actor Platform</h1>
          <nav className="flex items-center gap-4" aria-label="primary">
            {/* Role-aware nav: admin actions only for admins (tested in tests/shell.test.tsx). */}
            <Link to="/actors" className="text-sky-400 hover:text-sky-300">
              Actors
            </Link>
            <Link to="/reports" className="text-sky-400 hover:text-sky-300">
              Reports
            </Link>
            <Link to="/relationships" className="text-sky-400 hover:text-sky-300">
              Relationships
            </Link>
            <Link to="/timeline" className="text-sky-400 hover:text-sky-300">
              Timeline
            </Link>
            <Link to="/targeting" className="text-sky-400 hover:text-sky-300">
              Targeting
            </Link>
            <Link to="/vulnerabilities" className="text-sky-400 hover:text-sky-300">
              Vulns
            </Link>
            <Link to="/runs" className="text-sky-400 hover:text-sky-300">
              Ingestion
            </Link>
            {me.data.role === "admin" && (
              <Link to="/admin/tokens" className="text-sky-400 hover:text-sky-300">
                API Tokens
              </Link>
            )}
            <span className="text-sm text-slate-400">{me.data.email}</span>
            <button
              type="button"
              onClick={() => void onLogout()}
              className="rounded border border-slate-700 px-2 py-1 text-sm hover:bg-slate-800"
            >
              Sign out
            </button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-6">
        <Outlet />
      </main>
    </div>
  );
}
