/**
 * Ops status API surface (P9-05b). Feeds the admin backup-status dashboard widget — the UI
 * surfacing of the ADR-028 d4 manual-check monitoring posture (no external alert channel at
 * launch; detection = status markers + ops-status.sh + the RUNBOOK daily check, and this widget
 * is the dashboard-side signal).
 *
 * Server contract (delivered + verified by P9-05; see docs/RUNBOOK.md "Backup-status endpoint"):
 * GET /api/v1/ops/backup-status — admin-only (401 unauthenticated, 403 non-admin; denials are
 * audited server-side). ALWAYS 200 for an authenticated admin — every failure mode is encoded in
 * each leg's `state`, never an HTTP error. The two legs are INDEPENDENT by design (the PM's hard
 * requirement — BOTH status files surfaced): a stale/failed `copy` leg while `drill` stays ok is
 * the SOLE signal that the off-host replication leg silently died.
 *
 * Wire keys mirror the server schema exactly: the off-host leg serialises under "copy" (the
 * Python attribute is copy_leg only to avoid shadowing BaseModel.copy() — the frontend models
 * the wire shape, not the Python attribute).
 */

import { apiJson } from "./client";

/**
 * ok          — status file reports ok=true AND is fresh (within OPS_FRESHNESS_SECONDS, 48h)
 * failed      — status file reports ok=false, or is unreadable/malformed
 * stale       — last successful run is older than the freshness window
 * not-running — status file absent: the opt-in compose profile never ran (200, never a 500;
 *               NEUTRAL by posture on a dev stack — never an error)
 */
export type BackupLegState = "ok" | "failed" | "stale" | "not-running";

export interface BackupLegStatus {
  state: BackupLegState;
  /** Last-run timestamp (ISO-8601 UTC); null when the status file is missing/malformed. */
  ts: string | null;
  /**
   * Producer-authored detail (printable ASCII ≤300). Render VERBATIM as a text node — never
   * parsed as HTML: React text children escape by default and src carries no raw-HTML sinks
   * (enforced by tests/security.test.ts, the P7-01 rendering-boundary guard).
   */
  detail: string | null;
}

export interface BackupStatusResponse {
  /** scheduled-backup.sh leg — dump capture + restore drill (last-drill-status.json). */
  drill: BackupLegStatus;
  /** offhost-replicate.sh leg — restic replication to S3-compatible storage (last-copy-status.json). */
  copy: BackupLegStatus;
  /** When the endpoint produced this response (ISO-8601 UTC). */
  generated_at: string;
}

export function getBackupStatus(): Promise<BackupStatusResponse> {
  return apiJson<BackupStatusResponse>("/api/v1/ops/backup-status");
}