import { useQuery } from "@tanstack/react-query";

import { apiJson, ApiError } from "../api/client";
import { qk } from "../api/queryKeys";
import { EmptyView, ErrorView, LoadingView, PermissionDeniedView } from "../components/StateViews";

interface ApiTokenRow {
  id: string;
  name: string;
  scopes: string[];
}

export function TokensPage() {
  const query = useQuery({
    queryKey: qk.apiTokens.all,
    queryFn: () => apiJson<ApiTokenRow[]>("/api/v1/api-tokens"),
  });

  if (query.isPending) return <LoadingView label="Loading tokens…" />;
  if (query.error) {
    // Defense in depth: the route is admin-gated, but a stale/edited session must still see a
    // proper permission-denied view rather than raw failure.
    if (query.error instanceof ApiError && query.error.code === "permission_denied") {
      return <PermissionDeniedView error={query.error} />;
    }
    return <ErrorView error={query.error} />;
  }
  if (query.data.length === 0) return <EmptyView label="No API tokens yet." />;

  return (
    <ul className="space-y-2">
      {query.data.map((t) => (
        <li key={t.id} className="rounded border border-slate-800 bg-slate-900 p-3">
          <span className="font-medium text-slate-100">{t.name}</span>
          <span className="ml-2 text-sm text-slate-400">{t.scopes.join(", ")}</span>
        </li>
      ))}
    </ul>
  );
}
