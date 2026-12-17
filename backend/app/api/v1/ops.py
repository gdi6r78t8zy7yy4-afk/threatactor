"""Ops status endpoints (P9-05): backup freshness for the admin operations widget.

`GET /api/v1/ops/backup-status` — admin-only. Reads BOTH status files the backup chain
writes (PM hard requirement — the P9-05b widget must surface both legs):

* `last-drill-status.json` — scheduled-backup.sh (capture + restore drill), and
* `last-copy-status.json`  — offhost-replicate.sh (off-host restic replication),

each `{ok, ts, detail}`, mounted read-only into the api container at
`settings.ops_status_dir` (default /dumps — the backup-dumps named volume). A missing
file is an explicit `not-running` state with 200 — the backup profiles are opt-in, so
a dev stack without them is healthy-by-posture, never a 500. Staleness uses the same
documented window as scripts/ops-status.sh (`ops_freshness_seconds`, default 172800 =
48h = 2× the daily interval — the RUNBOOK monitoring-hook convention; both sides share
the OPS_FRESHNESS_SECONDS env knob).

This endpoint is the SOLE detection path for a silently-dead off-host leg: local dumps
keep succeeding while the copy leg goes stale — the copy state surfaces that.

Audit: GET read endpoint — no audit entry, matching the platform convention that the
audit log records state-changing actions (AGENTS.md §6); authz DENIALS are audited by
the shared require_roles dependency (deps.py), which this route declares.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Request

from app.api.deps import require_roles
from app.core.config import Settings
from app.schemas.ops import BackupLegStatus, BackupStatusResponse

logger = logging.getLogger("app.ops")

router = APIRouter(prefix="/ops", tags=["ops"])

DRILL_STATUS_FILE = "last-drill-status.json"
COPY_STATUS_FILE = "last-copy-status.json"
_MAX_RAW_SNIPPET = 160  # malformed-file detail: enough to diagnose, bounded in size


def _parse_ts(value: object) -> datetime | None:
    """Parse the producers' UTC ISO-8601 ts ('...Z'); None when absent/unparseable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _read_leg(
    path: Path, freshness_seconds: int, absent_detail: str, leg: str
) -> BackupLegStatus:
    """Derive one leg's state from its status file. NEVER raises: every failure mode
    (absent, unreadable, malformed, ok=false, stale) maps to a state on a 200 response
    — an ops endpoint that 500s on the very failures it exists to report is useless."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return BackupLegStatus(state="not-running", detail=absent_detail)
    except OSError as exc:
        # Includes NotADirectoryError when ops_status_dir points at a file, EACCES, ...
        logger.warning("ops_status.leg_unreadable", extra={"leg": leg, "error": str(exc)})
        return BackupLegStatus(
            state="failed",
            detail=f"status file unreadable: {exc.strerror or exc.errno or 'OS error'}",
        )

    if not raw.strip():
        return BackupLegStatus(state="failed", detail="status file is empty")

    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except ValueError:
        # The producers guarantee printable-ASCII JSON (QA-13 F-04); anything else means
        # something else wrote this file — surface a bounded snippet for diagnosis.
        logger.warning("ops_status.leg_malformed", extra={"leg": leg})
        snippet = raw[:_MAX_RAW_SNIPPET]
        return BackupLegStatus(
            state="failed",
            detail=f"status file is not valid JSON (first {len(snippet)} chars: {snippet})",
        )

    ok = data.get("ok")
    detail = data.get("detail")
    detail = detail if isinstance(detail, str) and detail else None
    ts = _parse_ts(data.get("ts"))

    if ok is not True:
        return BackupLegStatus(
            state="failed",
            ts=ts,
            detail=detail or "status file reports ok=false",
        )
    if ts is None:
        return BackupLegStatus(
            state="failed", detail="status file has no valid UTC ts (malformed)"
        )

    age_seconds = (datetime.now(UTC) - ts).total_seconds()
    if age_seconds > freshness_seconds:
        return BackupLegStatus(
            state="stale",
            ts=ts,
            detail=(
                f"last successful run is {int(age_seconds)}s old — beyond the "
                f"{freshness_seconds}s freshness window (2× the daily interval is the "
                "RUNBOOK convention)"
            ),
        )
    return BackupLegStatus(state="ok", ts=ts, detail=detail)


@router.get(
    "/backup-status",
    response_model=BackupStatusResponse,
    dependencies=[Depends(require_roles("admin"))],
)
async def backup_status(request: Request) -> BackupStatusResponse:
    """Admin-only backup freshness for both legs (drill + off-host copy)."""
    settings: Settings = request.app.state.settings
    status_dir = Path(settings.ops_status_dir)
    return BackupStatusResponse(
        drill=_read_leg(
            status_dir / DRILL_STATUS_FILE,
            settings.ops_freshness_seconds,
            "drill status file absent — backup sidecar (compose profile 'backups') "
            "not running (opt-in)",
            leg="drill",
        ),
        copy_leg=_read_leg(
            status_dir / COPY_STATUS_FILE,
            settings.ops_freshness_seconds,
            "copy status file absent — off-host replicator (compose profile 'offhost') "
            "not running (opt-in)",
            leg="copy",
        ),
        generated_at=datetime.now(UTC),
    )
