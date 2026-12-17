"""P9-07 — daily scheduled ingestion (arq cron) — unit tier.

Covers the pure, service-free surfaces of the scheduled-ingestion design
(ADR-028 decision 5: daily automated refresh; ADR-015: ATT&CK version bumps stay manual):

  * the status-file producer — byte shape scripts/ops-status.sh parses (anchored first-line
    "ok", quote-stripped printable-ASCII detail per the P8-08 json_safe convention, 300-char
    cap, atomic tmp→publish, no staging leftovers);
  * the technique-delta diff (new/changed since the previous run) — pure function;
  * the MISP leg gate (scheduled only when MISP_URL + MISP_API_KEY are configured);
  * cron registration in WorkerSettings (daily legs + weekly ATT&CK leg);
  * the new config knobs (defaults + range validation);
  * the INGEST_ENABLED=false no-op (disabled stacks write no status file → the
    ops-status ingest-status signal WARNs, the opt-in-absent posture).

Worker-side execution (real Redis/Postgres, stubbed feeds, heartbeat proof) lives in
test_scheduled_ingest_worker.py (integration tier). Red-first.
"""

from __future__ import annotations

import importlib
import os
import re
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from app.workers.ingest import (
    INGEST_STATUS_FILE,
    diff_snapshots,
    json_safe,
    misp_configured,
    scheduled_ingest,
    scheduled_ingest_attack,
    write_ingest_status,
)

# The byte contract scripts/ops-status.sh parses (leg_verdict/ingest_verdict anchor):
#   first line  ^[[:space:]]*\{[[:space:]]*"ok"[[:space:]]*:[[:space:]]*true
#   ts          ISO-8601 UTC  %Y-%m-%dT%H:%M:%SZ  (epoch_of_iso parses exactly this)
#   detail      one quoted token, no embedded quotes (json_safe strips them)
_FIRST_LINE_RE = re.compile(
    r'^\{"ok": (true|false), "ts": "\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", '
    r'"detail": "[^"]*"\}$'
)


# --------------------------------------------------------------------------- status file


def test_status_file_byte_shape_ok(tmp_path: Path) -> None:
    path = write_ingest_status(tmp_path, True, "daily: all legs ok")
    assert path == tmp_path / INGEST_STATUS_FILE
    content = path.read_text()
    lines = content.splitlines()
    assert len(lines) == 1, f"the producers' shape is ONE line + newline: {content!r}"
    assert content.endswith("\n")
    assert _FIRST_LINE_RE.match(lines[0]), lines[0]
    assert lines[0].startswith('{"ok": true,')
    # No staging leftover — the atomic tmp→publish contract.
    assert list(tmp_path.iterdir()) == [path], "a .tmp staging file must not survive"


def test_status_file_byte_shape_failed(tmp_path: Path) -> None:
    path = write_ingest_status(tmp_path, False, "daily: cisa_kev=FAILED(boom)")
    first = path.read_text().splitlines()[0]
    assert _FIRST_LINE_RE.match(first), first
    assert first.startswith('{"ok": false,'), first


def test_status_detail_json_safe_stripping(tmp_path: Path) -> None:
    # P8-08 json_safe convention (scripts/scheduled-backup.sh): strip JSON-hostile
    # characters and every non-printable-ASCII byte, then bound. The ops-status reader
    # extracts detail with a [^"]* sed capture — an embedded quote would corrupt it.
    nasty = 'quote"back\\slash\ncontrol\tchar bell\x07 high\x80\xff ' + "x" * 500
    cleaned = json_safe(nasty)
    assert '"' not in cleaned and "\\" not in cleaned
    assert all(32 <= ord(c) <= 126 for c in cleaned), "printable ASCII only"
    assert len(cleaned) <= 300, "the producers' 300-char bound"

    path = write_ingest_status(tmp_path, False, nasty)
    first = path.read_text().splitlines()[0]
    assert _FIRST_LINE_RE.match(first), f"the file must still parse: {first!r}"
    assert len(first) < 500, f"bounded detail keeps the line bounded: {len(first)}"


def test_write_ingest_status_raises_on_unwritable_dir(tmp_path: Path) -> None:
    # The helper propagates the OS error; the JOB suppresses it and warns (F-08 lesson:
    # a status-write failure must never kill the ingestion loop — the monitoring hook
    # alerts on the missing/stale file either way).
    ro = tmp_path / "ro"
    ro.mkdir()
    os.chmod(ro, stat.S_IRUSR | stat.S_IXUSR)  # 0500 — no write
    try:
        with pytest.raises(OSError):
            write_ingest_status(ro, True, "should not land")
    finally:
        os.chmod(ro, 0o755)


# --------------------------------------------------------------------------- delta diff


def test_diff_snapshots_new_changed_unchanged() -> None:
    pre = {
        "T1566": ("Phishing", "desc", "2.0", False, ("initial-access",)),
        "T1566.001": ("Spearphishing Attachment", "d", "2.1", False, ("initial-access",)),
    }
    post = {
        **pre,
        "T1566": ("Phishing", "desc", "9.9", False, ("initial-access",)),  # version bump
        "T8888": ("New Technique", "d", "1.0", False, ("execution",)),  # new id
    }
    new, changed = diff_snapshots(pre, post)
    assert new == 1, "T8888 is new since the previous run"
    assert changed == 1, "T1566 changed (version); T1566.001 untouched"


def test_diff_snapshots_identical_is_zero_delta() -> None:
    # The idempotent pinned re-ingest case (ADR-015): same bundle, second run → zero delta.
    snap = {"T1566": ("Phishing", "desc", "2.0", False, ())}
    assert diff_snapshots(snap, dict(snap)) == (0, 0)


def test_diff_snapshots_empty_pre_counts_all_new() -> None:
    post = {"T1566": ("Phishing", None, "2.0", False, ())}
    assert diff_snapshots({}, post) == (1, 0)


# --------------------------------------------------------------------------- leg gates


def test_misp_configured_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    # TASKS.md P9-07: MISP is config-gated default-off — the leg is scheduled ONLY when
    # both the URL and the API key are present (the registry factory's own contract).
    monkeypatch.delenv("MISP_URL", raising=False)
    monkeypatch.delenv("MISP_API_KEY", raising=False)
    assert misp_configured() is False
    monkeypatch.setenv("MISP_URL", "https://misp.example.org")
    assert misp_configured() is False, "URL alone is not enough"
    monkeypatch.setenv("MISP_API_KEY", "key")
    assert misp_configured() is True


# --------------------------------------------------------------------------- config knobs


_BASE = {
    "database_url": "postgresql+asyncpg://u:p@h:5432/db",
    "redis_url": "redis://h:6379/0",
}


def test_ingest_knob_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import Settings

    for var in (
        "INGEST_ENABLED",
        "INGEST_TAXII_ENABLED",
        "TAXII_URL",
        "TAXII_COLLECTION",
        "INGEST_HOUR",
        "INGEST_MINUTE",
        "INGEST_STATUS_DIR",
    ):
        monkeypatch.delenv(var, raising=False)
    s = Settings(**_BASE)
    assert s.ingest_enabled is True, "daily automated refresh is the ADR-028 d5 decision"
    assert s.ingest_taxii_enabled is False, "TAXII pull is OPTIONAL, default OFF"
    assert s.taxii_url == "" and s.taxii_collection == ""
    assert (s.ingest_hour, s.ingest_minute) == (4, 0), "daily legs default to 04:00 UTC"
    assert s.ingest_status_dir == "/ingest-status"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ingest_hour": 24},
        {"ingest_hour": -1},
        {"ingest_minute": 60},
        {"ingest_minute": -5},
    ],
)
def test_ingest_schedule_knobs_validated(kwargs: dict[str, int]) -> None:
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(**_BASE, **kwargs)


# --------------------------------------------------------------------------- cron registration


@pytest.fixture
def worker_settings_mod() -> Iterator[object]:
    """Reload app.workers.settings with the schedule knobs pinned (deterministic gate).

    WorkerSettings builds cron_jobs at import time from get_settings(); pinning the env
    + clearing the settings cache + reloading makes the registration contract testable
    without ambient-env luck. The module is reloaded again afterwards so no other suite
    sees the pinned build.
    """
    import app.workers.settings as ws
    from app.core.config import get_settings

    saved = {k: os.environ.get(k) for k in ("INGEST_HOUR", "INGEST_MINUTE")}
    os.environ["INGEST_HOUR"] = "4"
    os.environ["INGEST_MINUTE"] = "0"
    get_settings.cache_clear()
    mod = importlib.reload(ws)
    try:
        yield mod
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        get_settings.cache_clear()
        importlib.reload(ws)


def test_worker_settings_register_ingest_crons(worker_settings_mod: object) -> None:
    """P9-07 acceptance: the worker registers the daily + weekly ATT&CK ingestion crons.

    Daily legs (KEV/advisories/NVD/EPSS — TASKS.md P9-07) at the knob time; the ATT&CK
    weekly re-ingest of the PINNED version (ADR-028 d5 / ADR-015) on Monday 04:30 UTC.
    The P8-01 partition-maintenance cron must stay registered (no regression).
    """
    jobs = list(worker_settings_mod.WorkerSettings.cron_jobs)  # type: ignore[attr-defined]
    by_coro = {cj.coroutine.__name__: cj for cj in jobs}
    assert "maintain_partitions" in by_coro, "P8-01 cron must survive"

    daily = by_coro.get("scheduled_ingest")
    assert daily is not None, f"daily ingest cron missing: {sorted(by_coro)}"
    assert (daily.hour, daily.minute, daily.weekday) == (4, 0, None)

    attack = by_coro.get("scheduled_ingest_attack")
    assert attack is not None, f"weekly ATT&CK cron missing: {sorted(by_coro)}"
    assert (attack.weekday, attack.hour, attack.minute) == (0, 4, 30), (
        "weekly ATT&CK re-ingest: Monday 04:30 UTC"
    )

    # Both ingest jobs must be invocable as arq coroutines (cron() enforces this at
    # construction, but pin it explicitly — a typo'd name here is a silent no-op cron).
    assert callable(daily.coroutine) and callable(attack.coroutine)


def test_ingest_cron_timeouts_exceed_internal_deadline(worker_settings_mod: object) -> None:
    """F-18-02 consistency pin — the cross-layer constant drift no other test sees.

    arq kills a job at its EFFECTIVE timeout: CronJob.timeout_s when set, else the
    Worker's job_timeout — default 300s (arq worker.py:204) — and cron() defaults
    timeout=None (arq cron.py:142). RUN_TIMEOUT_SECONDS (the internal wait deadline
    whose expiry publishes TIMEOUT + ok=false) is 900s. With no explicit cron
    timeout, a firing running 300-900s is cancelled MID-WAIT — before any status
    publish: the TIMEOUT token is production-dead code and a persistently-slow
    firing leaves the previous day's ok=true file serving PASS for up to 48h
    (QA review 18 Probe 2 class). Both ingest crons must therefore carry an
    explicit timeout STRICTLY above the internal deadline, so the internal
    deadline is the reachable, observable failure path.
    """
    from app.workers.ingest import RUN_TIMEOUT_SECONDS

    jobs = list(worker_settings_mod.WorkerSettings.cron_jobs)  # type: ignore[attr-defined]
    by_coro = {cj.coroutine.__name__: cj for cj in jobs}
    for name in ("scheduled_ingest", "scheduled_ingest_attack"):
        cj = by_coro.get(name)
        assert cj is not None, f"{name} cron missing: {sorted(by_coro)}"
        assert cj.timeout_s is not None, (
            f"{name}: cron() must set timeout= explicitly — None falls back to arq's "
            f"default job_timeout=300s, which is BELOW the internal deadline "
            f"RUN_TIMEOUT_SECONDS={RUN_TIMEOUT_SECONDS}: arq would cancel the firing "
            "mid-wait, before any status publish (F-18-02)"
        )
        assert cj.timeout_s > RUN_TIMEOUT_SECONDS, (
            f"{name}: effective arq timeout {cj.timeout_s}s must strictly exceed the "
            f"internal deadline RUN_TIMEOUT_SECONDS={RUN_TIMEOUT_SECONDS} so the "
            "TIMEOUT(ok=false) path is reachable instead of a silent arq kill"
        )


# --------------------------------------------------------------------------- disabled gate


async def test_scheduled_ingest_disabled_is_a_noop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """INGEST_ENABLED=false (test/staging gate): no legs, no status file — the
    ops-status ingest-status signal then WARNs 'not configured/running' (opt-in-absent
    is healthy-by-posture, same convention as the backup legs)."""
    monkeypatch.setenv("INGEST_ENABLED", "false")
    monkeypatch.setenv("INGEST_STATUS_DIR", str(tmp_path))
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        assert await scheduled_ingest(None) == "ingest-disabled"
        assert await scheduled_ingest_attack(None) == "ingest-disabled"
        assert list(tmp_path.iterdir()) == [], "a disabled stack must write no status file"
    finally:
        get_settings.cache_clear()
