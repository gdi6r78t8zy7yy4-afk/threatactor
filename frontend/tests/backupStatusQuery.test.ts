import { describe, expect, it } from "vitest";

import { BACKUP_STATUS_REFRESH } from "../src/widgets/BackupStatusWidget";

// P9-05b refresh-design pin: the widget polls GET /api/v1/ops/backup-status with a 60s
// staleTime + 60s refetchInterval (rationale documented in the widget module header —
// backup runs are daily, the freshness window is 48h, and the ADR-028 d4 manual-check
// posture keeps the dashboard open during checks, so faster polling is waste and
// pure-manual refresh risks a stale read). The behavioral refetch path (error → Retry →
// legs render) is pinned by the Retry test in backupStatus.test.tsx; this file pins the
// interval constants themselves so the design cannot drift silently.
describe("backup-status refresh design (P9-05b)", () => {
  it("staleTime + refetchInterval are both 60s (documented, not ad-hoc)", () => {
    expect(BACKUP_STATUS_REFRESH.staleTime).toBe(60_000);
    expect(BACKUP_STATUS_REFRESH.refetchInterval).toBe(60_000);
  });
});