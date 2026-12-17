/**
 * Documented refresh design for the P9-05b backup-status feed — pinned by
 * tests/backupStatusQuery.test.ts so it cannot drift silently.
 *
 * Rationale: backup runs are daily and the freshness window is 48h (OPS_FRESHNESS_SECONDS),
 * so faster polling is waste; the ADR-028 d4 manual-check posture keeps the dashboard OPEN
 * during checks, so pure-manual refresh would risk a stale read. 60s matches the auth/me
 * staleTime convention (ShellLayout).
 *
 * Lives outside BackupStatusWidget.tsx because that module must export only components
 * (react/only-export-components — the frontend lints at zero warnings).
 */
export const BACKUP_STATUS_REFRESH = {
  staleTime: 60_000,
  refetchInterval: 60_000,
} as const;