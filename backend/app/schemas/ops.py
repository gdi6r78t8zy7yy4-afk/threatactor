"""Response contracts for the ops status surface (P9-05).

Feeds the P9-05b admin backup-status widget. The two legs are independent by design
(PM dual-file requirement): the drill leg mirrors scheduled-backup.sh's
last-drill-status.json, the copy leg mirrors offhost-replicate.sh's
last-copy-status.json — a stale copy file while the drill leg stays ok is the SOLE
detection path for a silently-dead off-host leg.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

#: ok          — status file reports ok=true AND is fresh (within the window)
#: failed      — status file reports ok=false, or the file is unreadable/malformed
#: stale       — last successful run is older than the freshness window
#: not-running — status file absent: the opt-in profile never ran (200, never a 500)
BackupLegState = Literal["ok", "failed", "stale", "not-running"]


class BackupLegStatus(BaseModel):
    """One backup leg's freshness, derived from its {ok, ts, detail} status file."""

    state: BackupLegState
    ts: datetime | None = None
    detail: str | None = None


class BackupStatusResponse(BaseModel):
    """GET /api/v1/ops/backup-status — both legs + generation time (UTC).

    The off-host leg serialises under the wire key "copy" (the PM-mandated shape); the
    Python attribute is copy_leg because a field named `copy` would shadow BaseModel's
    deprecated .copy() method (pydantic warns on the shadow).
    """

    drill: BackupLegStatus
    copy_leg: BackupLegStatus = Field(serialization_alias="copy")
    generated_at: datetime
