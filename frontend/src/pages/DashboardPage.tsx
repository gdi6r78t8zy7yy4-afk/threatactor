import { useSession } from "../auth/session";

/** Session summary — placeholder landing widget until Phase 2 dashboards land. */
export function DashboardPage() {
  const principal = useSession((s) => s.principal);
  if (!principal) return null;
  return (
    <section className="space-y-1">
      <h2 className="text-lg font-semibold text-slate-100">Session</h2>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 text-sm">
        <dt className="text-slate-400">Signed in as</dt>
        <dd className="text-slate-100">{principal.email}</dd>
        <dt className="text-slate-400">Role</dt>
        <dd className="text-slate-100">{principal.role}</dd>
        <dt className="text-slate-400">TLP clearance</dt>
        <dd className="text-slate-100">{principal.clearance_tlp}</dd>
      </dl>
    </section>
  );
}
