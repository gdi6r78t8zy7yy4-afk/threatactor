import { useState } from "react";
import { BrowserRouter, MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ShellLayout } from "./components/ShellLayout";
import { DashboardPage } from "./pages/DashboardPage";
import { LoginPage } from "./pages/LoginPage";
import { RunsPage } from "./pages/RunsPage";
import { TokensPage } from "./pages/TokensPage";
import { ActorsPage } from "./pages/ActorsPage";
import { ActorDetailPage } from "./pages/ActorDetailPage";
import { RelationshipsPage } from "./pages/RelationshipsPage";
import { TargetingPage } from "./pages/TargetingPage";
import { TimelinePage } from "./pages/TimelinePage";
import { VulnerabilitiesPage } from "./pages/VulnerabilitiesPage";
import { ReportsPage } from "./pages/ReportsPage";

/**
 * `initialEntries` switches to MemoryRouter for tests; production uses BrowserRouter.
 * Query defaults: no automatic retries (the client's single transparent refresh is the only
 * recovery mechanism we want), 30s staleTime baseline per ARCH §5 staleTime policy.
 */
export function App({ initialEntries }: { initialEntries?: string[] }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: { queries: { retry: false, staleTime: 30_000 } },
      }),
  );

  const tree = (
    <QueryClientProvider client={client}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<ShellLayout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/actors" element={<ActorsPage />} />
          <Route path="/actors/:actorId" element={<ActorDetailPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/relationships" element={<RelationshipsPage />} />
          <Route path="/timeline" element={<TimelinePage />} />
          <Route path="/targeting" element={<TargetingPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/runs" element={<RunsPage />} />
          <Route path="/admin/tokens" element={<TokensPage />} />
        </Route>
      </Routes>
    </QueryClientProvider>
  );

  return initialEntries ? (
    <MemoryRouter initialEntries={initialEntries}>{tree}</MemoryRouter>
  ) : (
    <BrowserRouter>{tree}</BrowserRouter>
  );
}
