"""P9-07: daily scheduled ingestion — arq cron jobs (ADR-028 decision 5).

Cadence (TASKS.md P9-07): KEV + CISA advisories + NVD + EPSS daily at the configured
UTC time (INGEST_HOUR:INGEST_MINUTE); MITRE ATT&CK re-ingests its PINNED release
weekly (Monday 04:30 UTC) — version bumps stay a manual ADR-level decision (ADR-015),
this module ingests data, it never decides versions. MISP is scheduled only when
MISP_URL + MISP_API_KEY are configured; the STIX/TAXII pull leg is
INGEST_TAXII_ENABLED-gated, default OFF (zero TAXII calls when off).

Execution-path reuse (P8-07/KI-016): every connector leg inserts a 'queued'
collection_run row (trigger='scheduled') and enqueues the SAME `run_collection` job
the manual trigger uses — the worker adopts the row through the sanctioned runner, so
collection_run recording and RunsPage surfacing come for free, and a dead worker can
never orphan a queued row differently than the manual path. The job then waits for
its runs to reach a terminal state (deadline-bounded) so the failure signal reflects
real outcomes, not enqueue success.

Failure observability (the P9-07 contract): every firing writes
/ingest-status/last-ingest-status.json {ok, ts, detail} — the same byte shape and
json_safe conventions as the backup producers (scripts/scheduled-backup.sh), read by
scripts/ops-status.sh as the ingest-status signal. A cron that stops firing ages the
file past the freshness window and the signal FAILs (dead-cron semantics, same as the
backup legs). A status-write failure warns loudly but never kills the loop (F-08
lesson); the monitoring hook alerts on the missing/stale file either way.

Timeout layering (F-18-02): RUN_TIMEOUT_SECONDS is the INTERNAL wait deadline — when
it passes, non-terminal legs are reported TIMEOUT and the firing publishes ok=false.
Both ingest crons are registered with timeout=INGEST_CRON_TIMEOUT_SECONDS (=
RUN_TIMEOUT_SECONDS + margin), because arq otherwise kills a firing at its default
job_timeout (300s, arq worker.py:204) MID-WAIT, before any status publish. With the
cron timeout strictly above the internal deadline, the internal deadline is the
reachable, observable failure path and arq's kill is the far-out safety net — a
firing killed at that layer still publishes ok=false (the jobs' CancelledError
handler) instead of dying silently.

Worker-slot budget (F-18-04): a cron job occupies ONE worker slot for its whole
lifetime — the firing waits for the legs to drain before it returns. arq's default
max_jobs=10 leaves ≥9 slots for the run_collection jobs a firing enqueues; at
max_jobs=1 or 2 the waiting firing would starve the very runs it waits for (every
firing → TIMEOUT). WorkerSettings pins max_jobs=10 explicitly so the assumption is
visible and changeable deliberately: any change must keep max_jobs ≥ 2.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from arq.connections import ArqRedis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.connectors.taxii import TaxiiClient
from app.core.config import Settings, get_settings

logger = logging.getLogger("app.workers.ingest")

#: Status file name — scripts/ops-status.sh reads exactly this from the ingest volume.
INGEST_STATUS_FILE = "last-ingest-status.json"

#: Daily legs (TASKS.md P9-07): KEV + advisories daily; NVD/EPSS daily (their own
#: bounded backoff lives in the connectors — nothing to re-invent here).
DAILY_CONNECTORS: tuple[str, ...] = ("cisa_kev", "cisa_advisories", "nvd", "epss")
MISP_CONNECTOR = "misp"  # config-gated (registry factory contract: URL + API key)
ATTACK_CONNECTOR = "mitre_attack"  # weekly pinned re-ingest (ADR-015/ADR-028 d5)

#: Weekly ATT&CK leg schedule — Monday 04:30 UTC. Cadence changes are ADR-level
#: (like the version pin itself), so this is a constant, not an env knob.
ATTACK_CRON_WEEKDAY = 0  # arq/datetime weekday: 0 = Monday
ATTACK_CRON_HOUR = 4
ATTACK_CRON_MINUTE = 30

#: The wait-for-terminal deadline: a leg still non-terminal after this is a TIMEOUT
#: leg (ok=false). Generous against the connectors' own caps (30s timeout × 4 attempts
#: + backoff ≈ minutes worst case); bounds the cron job's worker-slot occupancy.
RUN_TIMEOUT_SECONDS = 900
POLL_INTERVAL_SECONDS = 5.0

#: F-18-02 — worker-level job timeout for both ingest crons (WorkerSettings
#: registers timeout=INGEST_CRON_TIMEOUT_SECONDS). arq kills a job at its EFFECTIVE
#: timeout: CronJob.timeout_s when set, else the Worker's job_timeout (default 300s,
#: arq worker.py:204) — and cron() defaults timeout=None (arq cron.py:142). Without
#: an explicit timeout, a firing running past 300s is cancelled MID-WAIT, before the
#: internal deadline can publish its TIMEOUT(ok=false) status. With the cron timeout
#: STRICTLY above RUN_TIMEOUT_SECONDS, the internal deadline is the reachable,
#: observable failure path and arq's kill is the far-out safety net — a firing
#: killed at that layer still publishes ok=false (the jobs' CancelledError
#: handler) instead of dying silently. The margin covers the legs' tail work
#: (enqueue, TAXII leg, ATT&CK snapshot, status publish) outside the wait loop.
INGEST_CRON_TIMEOUT_MARGIN_SECONDS = 300
INGEST_CRON_TIMEOUT_SECONDS = RUN_TIMEOUT_SECONDS + INGEST_CRON_TIMEOUT_MARGIN_SECONDS

#: Published when arq kills a firing at the worker-level job timeout (F-18-02):
#: the internal deadline never got to record terminal outcomes for that firing.
KILLED_MARKER = "KILLED(arq job timeout exceeded - firing cancelled mid-wait)"

#: Detail bound — mirrors scheduled-backup.sh json_safe (300 chars, printable ASCII).
STATUS_DETAIL_MAX_CHARS = 300

_SNAPSHOT_SQL = text(
    "SELECT technique_id, name, description, stix_version, deprecated, tactics"
    " FROM attack_technique"
)  # fmt: skip


# --------------------------------------------------------------------------- status file


def json_safe(detail: str) -> str:
    """Mirror of scripts/scheduled-backup.sh json_safe: strip JSON-hostile characters
    and every non-printable-ASCII byte, then bound. The ops-status reader extracts
    detail with a [^"]* capture — an embedded quote would corrupt it."""
    cleaned = "".join(
        ch for ch in detail if ch not in ('"', "\\") and 32 <= ord(ch) <= 126
    )
    return cleaned[:STATUS_DETAIL_MAX_CHARS]


def write_ingest_status(status_dir: str | Path, ok: bool, detail: str) -> Path:
    """Atomically publish {ok, ts, detail} — the producers' fixed byte shape
    (printf '{"ok": %s, "ts": "%s", "detail": "%s"}\\n'), tmp-staged then renamed.

    Raises OSError on an unwritable directory — callers treat a publish failure as a
    warning, never as a leg failure (F-08 lesson: the status write must not kill the
    loop; the ops-status signal FAILs on the missing/stale file either way).
    """
    directory = Path(status_dir)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / INGEST_STATUS_FILE
    ok_literal = "true" if ok else "false"
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = f'{{"ok": {ok_literal}, "ts": "{ts}", "detail": "{json_safe(detail)}"}}\n'
    staging = target.with_name(target.name + ".tmp")
    staging.write_text(payload, encoding="ascii")
    os.replace(staging, target)  # atomic publish (POSIX rename within the volume)
    return target


def _publish_status(settings: Settings, ok: bool, detail: str) -> None:
    try:
        path = write_ingest_status(settings.ingest_status_dir, ok, detail)
        logger.info(
            "worker.ingest.status_published",
            extra={"path": str(path), "ok": ok, "detail": json_safe(detail)},
        )
    except OSError as exc:
        logger.warning(
            "worker.ingest.status_write_failed",
            extra={"dir": settings.ingest_status_dir, "error": str(exc)},
        )


# --------------------------------------------------------------------------- delta diff


def diff_snapshots(
    pre: Mapping[str, tuple[Any, ...]], post: Mapping[str, tuple[Any, ...]]
) -> tuple[int, int]:
    """(new, changed) technique counts between two catalog snapshots.

    new     = technique_ids present in `post` only (never stored before).
    changed = ids present in both whose stored content differs (name/description/
              version/deprecated/tactics — exactly the columns the connector's
              version-guarded upsert rewrites).
    An identical re-ingest of the pinned release yields (0, 0) — the ADR-015
    idempotent re-run contract expressed as a number.
    """
    new = len(post.keys() - pre.keys())
    changed = sum(1 for key, value in post.items() if key in pre and pre[key] != value)
    return new, changed


async def _snapshot_techniques(engine: AsyncEngine) -> dict[str, tuple[Any, ...]]:
    async with engine.connect() as conn:
        rows = (await conn.execute(_SNAPSHOT_SQL)).mappings().all()
    return {
        str(row["technique_id"]): (
            row["name"],
            row["description"],
            row["stix_version"],
            row["deprecated"],
            tuple(row["tactics"]),
        )
        for row in rows
    }


# --------------------------------------------------------------------------- leg gates


def misp_configured() -> bool:
    """MISP leg gate — the registry factory's own contract (URL + API key), read
    env-first so CI needs no .env (registry.py convention)."""
    return bool(os.environ.get("MISP_URL") and os.environ.get("MISP_API_KEY"))


# --------------------------------------------------------------------------- queue + runs


async def _open_queue(ctx: object | None, settings: Settings) -> tuple[ArqRedis, bool]:
    """Resolve the queue seam across the THREE real call shapes (F-18-01).

    (a) arq 0.28.0 runtime: run_cron ENQUEUES the cron as a normal job
        (worker.py:754-767) and run_job passes a DICT ctx —
        ``ctx = {**self.ctx, **job_ctx}`` (worker.py:582) — with the worker's
        pool nested at ``ctx['redis']`` (worker.py:361). Reuse it (owns=False):
        no extra connection churn per firing.
    (b) None (direct call — tests, manual runs): build a lazy client via
        ArqRedis.from_url exactly like the API lifespan does (owns=True).
    (c) a ready ArqRedis (existing direct-call path): pass through (owns=False).

    A dict ctx WITHOUT a usable pool degrades to (b) — the lazy client — rather
    than failing every leg on a seam mismatch.
    """
    if isinstance(ctx, Mapping):
        pool = ctx.get("redis")
        if isinstance(pool, ArqRedis):
            return pool, False
        logger.warning(
            "worker.ingest.arq_ctx_without_pool",
            extra={"ctx_keys": sorted(str(k) for k in ctx)},
        )
    elif ctx is not None:
        return cast("ArqRedis", ctx), False
    return cast("ArqRedis", ArqRedis.from_url(settings.redis_url)), True


async def _schedule_connector(
    engine: AsyncEngine, queue: ArqRedis, name: str
) -> tuple[str, str | None]:
    """Insert the 'queued' row + enqueue run_collection for one connector leg.

    Mirrors runs_service.trigger's contract: advisory-lock serialised dedup (an
    already queued/running run for this connector means the data is being refreshed
    anyway — skip, don't duplicate), and an enqueue failure marks the row failed
    immediately so a dead redis can never orphan a queued row.
    Returns (disposition, run_id|None).
    """
    async with engine.begin() as conn:
        # Advisory-lock serialised dedup — the exact runs_service.trigger pattern
        # (partitioned tables forbid a global unique index on connector alone).
        await conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:c))"), {"c": name})
        active = (
            await conn.execute(
                text("SELECT id FROM collection_run WHERE connector = :c"
                     " AND status IN ('queued','running') LIMIT 1"),
                {"c": name},
            )
        ).first()
        if active is not None:
            return "skipped(active run)", None
        row = (
            await conn.execute(
                text("INSERT INTO collection_run (connector, status, trigger)"
                     " VALUES (:c, 'queued', 'scheduled') RETURNING id"),
                {"c": name},
            )
        ).mappings().one()
    run_id = str(row["id"])

    try:
        await queue.enqueue_job("run_collection", name)
    except Exception as exc:  # noqa: BLE001 — any redis failure must not orphan the row
        logger.error(
            "worker.ingest.enqueue_failed",
            extra={"connector": name, "error": str(exc)},
        )
        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE collection_run SET status = 'failed', finished_at = now(),"
                     " error_summary = :e WHERE id = CAST(:id AS uuid)"
                     " AND status::text = 'queued'"),
                {"e": f"Enqueue failed: {type(exc).__name__}: {exc}"[:2000], "id": run_id},
            )
        return "FAILED(enqueue failed)", run_id
    return "queued", run_id


async def _await_runs(
    engine: AsyncEngine, scheduled: dict[str, str]
) -> dict[str, tuple[str, int, str | None]]:
    """Wait for every scheduled run to reach a terminal state (deadline-bounded).

    Returns name → (status, records_ingested, error_summary); legs still non-terminal
    at the deadline are reported as 'timeout' — the job never hangs a worker slot
    indefinitely (the dead-worker case must surface, not wedge).
    """
    outcomes: dict[str, tuple[str, int, str | None]] = {}
    pending = dict(scheduled)
    deadline = time.monotonic() + RUN_TIMEOUT_SECONDS
    while pending:
        id_to_name = {run_id: name for name, run_id in pending.items()}
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    text("SELECT id, status::text AS status, records_ingested, error_summary"
                         " FROM collection_run WHERE id = ANY(CAST(:ids AS uuid[]))"),
                    {"ids": list(id_to_name)},
                )
            ).mappings().all()
        for row in rows:
            status = str(row["status"])
            if status not in ("queued", "running"):
                outcomes[id_to_name[str(row["id"])]] = (
                    status,
                    int(row["records_ingested"]),
                    row["error_summary"],
                )
        pending = {
            name: run_id
            for name, run_id in pending.items()
            if name not in outcomes
        }
        if not pending:
            break
        if time.monotonic() >= deadline:
            for name in pending:
                outcomes[name] = ("timeout", 0, None)
            break
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
    return outcomes


def _outcome_token(
    outcome: tuple[str, int, str | None] | None, fallback: str
) -> str:
    if outcome is None:
        return fallback
    status, count, summary = outcome
    if status == "success":
        return f"ok({count})"
    if status == "timeout":
        return f"TIMEOUT(not terminal within {RUN_TIMEOUT_SECONDS}s)"
    return f"FAILED({(summary or 'no detail recorded')[:200]})"


# --------------------------------------------------------------------------- TAXII leg


async def _run_taxii_leg(settings: Settings) -> str:
    """The OPTIONAL STIX/TAXII pull leg — returns its status token.

    Default OFF ⇒ zero calls (the client is never constructed). When enabled the leg
    discovers the server, pulls the configured collection (or the first one), and the
    TaxiiClient validates the payload as a STIX 2.1 bundle (hostile-input safe, SSRF-
    guarded transport). Persistence is deliberately out of scope — the TAXII client is
    a foundation with no collect() semantics (registry.py); the object count lands on
    the status surface.
    """
    if not settings.ingest_taxii_enabled:
        return "taxii=off"
    if not settings.taxii_url:
        return "taxii=FAILED(enabled but TAXII_URL not set)"
    try:
        client = TaxiiClient(settings.taxii_url)
        discovery = await client.discover()
        collections = discovery.get("collections") or []
        collection_id = settings.taxii_collection
        if not collection_id and collections:
            first = collections[0]
            collection_id = str(first.get("id", "")) if isinstance(first, dict) else ""
        if not collection_id:
            return "taxii=FAILED(discovery returned no collections)"
        objects = await client.get_collection_objects(collection_id)
        return f"taxii=ok({len(objects)} objects)"
    except Exception as exc:  # noqa: BLE001 — leg isolation: one bad feed must not
        # mask the connector legs' outcomes; the token carries the failure reason.
        return f"taxii=FAILED({type(exc).__name__}: {exc})"


# --------------------------------------------------------------------------- jobs


def _detail_is_ok(tokens: list[str]) -> bool:
    return not any("=FAILED" in token or "TIMEOUT(" in token for token in tokens)


async def scheduled_ingest(ctx: object | None) -> str:
    """Daily scheduled ingestion (arq cron — registered in WorkerSettings).

    Schedules every daily leg through the P8-07 queued→run_collection path, runs the
    optional TAXII leg, waits for terminal outcomes, and publishes the ingest status
    file. INGEST_ENABLED=false ⇒ no-op with no status file (the ops-status signal
    then WARNs 'not configured/running' — the opt-in-absent posture).

    ctx: arq 0.28.0's run_job hands cron coroutines a DICT — {'redis': <ArqRedis
    pool>, 'job_id', 'job_try', 'enqueue_time', 'score'} (worker.py:582/:361/
    :595; run_cron enqueues the cron as a normal job, :754-767). Typed `object`
    per arq's WorkerCoroutine protocol; _open_queue resolves all three real
    call shapes (arq dict / None direct-call / ArqRedis pass-through) —
    F-18-01. The previous "arq passes the pool; the dict annotation is stale"
    premise was FALSE for the shipped runtime — every leg failed with
    AttributeError until this seam was fixed.
    """
    settings = get_settings()
    if not settings.ingest_enabled:
        logger.info("worker.ingest.disabled", extra={"knob": "INGEST_ENABLED"})
        return "ingest-disabled"

    engine = create_async_engine(settings.database_url)
    queue, owns_queue = await _open_queue(ctx, settings)
    try:
        scheduled: dict[str, str] = {}
        tokens: list[str] = []
        for name in DAILY_CONNECTORS:
            disposition, run_id = await _schedule_connector(engine, queue, name)
            if run_id is not None and disposition == "queued":
                scheduled[name] = run_id
            else:
                tokens.append(f"{name}={disposition}")

        if misp_configured():
            disposition, run_id = await _schedule_connector(
                engine, queue, MISP_CONNECTOR
            )
            if run_id is not None and disposition == "queued":
                scheduled[MISP_CONNECTOR] = run_id
            else:
                tokens.append(f"{MISP_CONNECTOR}={disposition}")
        else:
            tokens.append(f"{MISP_CONNECTOR}=skipped(not configured)")

        taxii_token = await _run_taxii_leg(settings)
        tokens.append(taxii_token)

        outcomes = await _await_runs(engine, scheduled)
        for name in DAILY_CONNECTORS:
            if name in scheduled:
                tokens.append(f"{name}={_outcome_token(outcomes.get(name), 'queued')}")
        if MISP_CONNECTOR in scheduled:
            tokens.append(
                f"{MISP_CONNECTOR}={_outcome_token(outcomes.get(MISP_CONNECTOR), 'queued')}"
            )
        detail = "daily: " + " ".join(tokens)
        ok = _detail_is_ok(tokens)

        logger.info(
            "worker.ingest.daily_complete",
            extra={"ok": ok, "detail": json_safe(detail), "runs": len(scheduled)},
        )
        _publish_status(settings, ok, detail)
        return "scheduled-ingest:ok" if ok else "scheduled-ingest:failed"
    except asyncio.CancelledError:
        # F-18-02: arq killed this firing at the worker-level job timeout (only
        # reachable past INGEST_CRON_TIMEOUT_SECONDS — the internal deadline
        # normally fires first and publishes TIMEOUT). Publish an observable
        # failure instead of dying silently: without this, the status file keeps
        # the PREVIOUS firing's ok=true and serves PASS for up to 48h.
        _publish_status(settings, False, f"daily: {KILLED_MARKER}")
        raise
    finally:
        await engine.dispose()
        if owns_queue:
            await queue.aclose()


async def scheduled_ingest_attack(ctx: object | None) -> str:
    """Weekly ATT&CK re-ingest of the PINNED release (Monday 04:30 UTC cron).

    Same queued→run_collection path as the daily legs; additionally snapshots the
    technique catalog before the run and diffs it afterwards — the technique delta
    (new/changed since the previous run) lands in the status detail and the worker
    log. ADR-015 boundary: this job ingests data; it never decides ATT&CK version
    bumps (a manual, ADR-level repo change). ctx: see scheduled_ingest.
    """
    settings = get_settings()
    if not settings.ingest_enabled:
        logger.info("worker.ingest.disabled", extra={"knob": "INGEST_ENABLED"})
        return "ingest-disabled"

    engine = create_async_engine(settings.database_url)
    queue, owns_queue = await _open_queue(ctx, settings)
    try:
        pre = await _snapshot_techniques(engine)
        disposition, run_id = await _schedule_connector(engine, queue, ATTACK_CONNECTOR)

        outcome: tuple[str, int, str | None] | None = None
        if run_id is not None and disposition == "queued":
            outcomes = await _await_runs(engine, {ATTACK_CONNECTOR: run_id})
            outcome = outcomes.get(ATTACK_CONNECTOR)

        if outcome is not None and outcome[0] == "success":
            post = await _snapshot_techniques(engine)
            new, changed = diff_snapshots(pre, post)
            token = _outcome_token(outcome, "queued")
            detail = (
                f"weekly: {ATTACK_CONNECTOR}={token} "
                f"delta=+{new} new ~{changed} changed"
            )
            logger.info(
                "worker.ingest.attack_delta",
                extra={"new": new, "changed": changed, "records": outcome[1]},
            )
        elif disposition != "queued":
            detail = f"weekly: {ATTACK_CONNECTOR}={disposition}"
        else:
            detail = f"weekly: {ATTACK_CONNECTOR}={_outcome_token(outcome, 'queued')}"
        ok = _detail_is_ok([detail])

        logger.info(
            "worker.ingest.weekly_complete",
            extra={"ok": ok, "detail": json_safe(detail)},
        )
        _publish_status(settings, ok, detail)
        return "scheduled-ingest-attack:ok" if ok else "scheduled-ingest-attack:failed"
    except asyncio.CancelledError:
        # F-18-02: see scheduled_ingest — an arq-killed firing must surface
        # ok=false, never die silently behind the previous firing's ok=true.
        _publish_status(settings, False, f"weekly: {KILLED_MARKER}")
        raise
    finally:
        await engine.dispose()
        if owns_queue:
            await queue.aclose()
