/** Shared loading/error/empty views — every async panel uses these so states are consistent. */

import { ApiError } from "../api/client";

export function LoadingView({ label }: { label: string }) {
  return (
    <p role="status" className="text-slate-400">
      {label}
    </p>
  );
}

export function ErrorView({ error }: { error: unknown }) {
  // Envelope message only — ApiError already dropped `details` at the boundary.
  const message =
    error instanceof ApiError ? error.message : "An unexpected error occurred.";
  return (
    <p role="alert" className="text-red-400">
      {message}
    </p>
  );
}

export function PermissionDeniedView({ error }: { error: unknown }) {
  const message = error instanceof ApiError ? error.message : null;
  return (
    <section aria-label="permission denied" className="space-y-1">
      <h2 className="text-lg font-semibold text-amber-400">Permission denied</h2>
      {message && <p className="text-slate-300">{message}</p>}
    </section>
  );
}

export function EmptyView({ label }: { label: string }) {
  return <p className="text-slate-400">{label}</p>;
}
