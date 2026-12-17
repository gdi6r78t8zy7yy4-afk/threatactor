"""P9-07 — scheduled ingestion worker jobs (integration tier).

Real Postgres + real test Redis; every FEED is stubbed — no live external calls:
  * registry connectors are replaced with deterministic fakes (the test_runs_api idiom);
    the fakes upsert one evidence row per run through the ADR-016 external_ref pattern,
    so idempotent re-runs are proven against real rows, not just counts;
  * the ATT&CK weekly leg runs the REAL connector over httpx.MockTransport serving a
    modified recorded fixture — delta detection (new/changed techniques) end-to-end;
  * the TAXII leg stubs TaxiiClient at the module seam (zero live calls when off).

Proves the P9-07 acceptance core: cron jobs reuse the P8-07 queued→run_collection
execution path (collection_run rows with trigger='scheduled' → RunsPage for free),
failures land in the run row AND the ingest status file (ok=false), MISP/TAXII are
config-gated default-off, re-runs are idempotent, the wait loop is deadline-bounded,
and the worker heartbeat (arq:queue:health-check) stays green with the crons
registered. Red-first.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import stat
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest
from arq.connections import ArqRedis, RedisSettings
from arq.cron import cron
from arq.worker import Worker
from db_utils import dsn, env_file_value, fresh_database, pg_params
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.mitre_attack import MitreAttackConnector
from app.workers.ingest import (
    INGEST_STATUS_FILE,
    scheduled_ingest,
    scheduled_ingest_attack,
)
from app.workers.jobs import maintain_partitions, run_collection

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_p907_ingest"

DAILY = ("cisa_kev", "cisa_advisories", "nvd", "epss")
FIXTURE = Path(__file__).parent / "fixtures" / "attack_bundle_sample.json"


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def ingest_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


def _redis_dsn() -> str:
    return (
        f"redis://:{env_file_value('REDIS_PASSWORD')}"
        f"@127.0.0.1:{env_file_value('REDIS_PORT')}/11"
    )


@pytest.fixture(autouse=True)
def _ingest_env(
    monkeypatch: pytest.MonkeyPatch, ingest_db: str, tmp_path: Path
) -> Iterator[None]:
    """Deterministic environment for every test in this module."""
    monkeypatch.setenv("DATABASE_URL", dsn(ingest_db))
    monkeypatch.setenv("REDIS_URL", _redis_dsn())
    monkeypatch.setenv("INGEST_ENABLED", "true")
    monkeypatch.setenv("INGEST_STATUS_DIR", str(tmp_path))
    for var in (
        "INGEST_TAXII_ENABLED",
        "TAXII_URL",
        "TAXII_COLLECTION",
        "MISP_URL",
        "MISP_API_KEY",
        "INGEST_HOUR",
        "INGEST_MINUTE",
    ):
        monkeypatch.delenv(var, raising=False)
    from app.core.config import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _ingest_clean(ingest_db: str) -> AsyncIterator[None]:
    """No rows/jobs may leak across tests (queued runs leave DB rows AND arq jobs)."""
    from redis.asyncio import Redis

    await _sql(
        ingest_db,
        "DELETE FROM collection_run WHERE connector = ANY($1)",
        list(DAILY) + ["misp", "mitre_attack"],
    )
    await _sql(ingest_db, "DELETE FROM evidence WHERE external_ref LIKE 'p907:%'")
    await _sql(ingest_db, "DELETE FROM source WHERE publisher LIKE 'P9-07 fake%'")
    r = Redis.from_url(_redis_dsn())
    await r.flushdb()  # db 11 is dedicated to these tests
    await r.aclose()
    yield


@pytest.fixture(autouse=True)
def _fast_poll(monkeypatch: pytest.MonkeyPatch) -> None:
    """Speed: the wait loop polls at 0.5s in tests (production default stays 5s)."""
    import app.workers.ingest as ingest_mod

    monkeypatch.setattr(ingest_mod, "POLL_INTERVAL_SECONDS", 0.5)


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _run_with_worker(job: Any, *args: Any) -> str:  # noqa: ANN401
    """Run the job while an in-process arq worker drains the run_collection jobs it
    enqueues (the sanctioned in-process entry point — test_runs_api idiom)."""
    worker = Worker(
        functions=[run_collection],
        redis_settings=RedisSettings.from_dsn(_redis_dsn()),
        handle_signals=False,
        max_jobs=10,
    )
    task = asyncio.create_task(worker.async_run())
    try:
        return str(await job(*args))
    finally:
        await worker.close()  # waits for the running jobs to finish
        with contextlib.suppress(asyncio.CancelledError):
            await task


def _status_file(tmp_path: Path) -> dict[str, Any]:  # type: ignore[type-arg]
    """Parse the ingest status file the way scripts/ops-status.sh does (anchored ok)."""
    path = tmp_path / INGEST_STATUS_FILE
    assert path.is_file(), f"no ingest status file written at {path}"
    first = path.read_text().splitlines()[0]
    assert first.startswith('{"ok": '), first
    ok = json.loads(path.read_text())
    assert ok["ok"] is True or ok["ok"] is False
    return ok  # type: ignore[return-value]


def _patch_registry(monkeypatch: pytest.MonkeyPatch, names: list[str], fail: set[str]) -> None:
    import app.connectors.registry as registry_mod

    for name in names:
        monkeypatch.setitem(
            registry_mod.REGISTRY,
            name,
            lambda engine, _n=name: FakeIngestConnector(engine, _n, fail=_n in fail),
        )


# --------------------------------------------------------------------------- fake feed


class FakeIngestConnector:
    """Duck-typed connector (test_runs_api idiom). Upserts ONE evidence row per run
    through the ADR-016 external_ref pattern — re-runs update in place, never duplicate."""

    def __init__(self, engine: AsyncEngine, name: str, fail: bool = False) -> None:
        self._engine = engine
        self.name = name
        self.fail = fail

    async def collect(self) -> int:
        if self.fail:
            raise RuntimeError("boom")
        publisher = f"P9-07 fake ({self.name})"
        async with self._engine.begin() as conn:
            row = (
                await conn.execute(
                    text("SELECT id FROM source WHERE publisher = :p LIMIT 1"),
                    {"p": publisher},
                )
            ).mappings().first()
            if row is None:
                row = (
                    await conn.execute(
                        text("INSERT INTO source (publisher, kind)"
                             " VALUES (:p, 'osint') RETURNING id"),
                        {"p": publisher},
                    )
                ).mappings().one()
            await conn.execute(
                text("INSERT INTO evidence (external_ref, summary, source_id)"
                     " VALUES (:ref, :s, CAST(:sid AS uuid))"
                     " ON CONFLICT (external_ref) DO UPDATE SET summary = EXCLUDED.summary"),
                {
                    "ref": f"p907:{self.name}:event-1",
                    "s": f"synthetic {self.name} event",
                    "sid": str(row["id"]),
                },
            )
        return 5


# --------------------------------------------------------------------------- daily job


async def test_daily_job_schedules_all_legs_and_writes_ok_status(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Acceptance core: the daily cron job reuses the P8-07 path — queued row per
    connector (trigger='scheduled' → RunsPage), run driven to terminal, status file ok."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    result = await _run_with_worker(scheduled_ingest, None)
    assert result == "scheduled-ingest:ok"

    rows = await _sql(
        ingest_db,
        "SELECT connector, status::text AS status, trigger, records_ingested"
        " FROM collection_run WHERE connector = ANY($1) ORDER BY connector",
        list(DAILY),
    )
    assert {r["connector"] for r in rows} == set(DAILY)
    for r in rows:
        assert r["status"] == "success", dict(r)
        assert r["trigger"] == "scheduled", dict(r)
        assert r["records_ingested"] == 5, dict(r)

    status = _status_file(tmp_path)
    assert status["ok"] is True
    for name in DAILY:
        assert f"{name}=ok(5)" in status["detail"], status["detail"]
    assert "misp=skipped(not configured)" in status["detail"]
    assert "taxii=off" in status["detail"]
    # Freshness contract: ts parses with the ops-status.sh epoch_of_iso format.
    assert status["ts"].endswith("Z") and "T" in status["ts"]


async def test_daily_job_failure_lands_in_run_row_and_status_file(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing leg FAILS the status signal AND surfaces in collection_run (RunsPage)
    — the other legs are unaffected (independent-leg semantics, like the backup legs)."""
    _patch_registry(monkeypatch, list(DAILY), fail={"cisa_kev"})
    result = await _run_with_worker(scheduled_ingest, None)
    assert result == "scheduled-ingest:failed"

    rows = await _sql(
        ingest_db,
        "SELECT connector, status::text AS status, error_summary"
        " FROM collection_run WHERE connector = ANY($1)",
        list(DAILY),
    )
    by_connector = {r["connector"]: r for r in rows}
    assert by_connector["cisa_kev"]["status"] == "failed"
    assert "boom" in (by_connector["cisa_kev"]["error_summary"] or "")
    assert by_connector["nvd"]["status"] == "success"

    status = _status_file(tmp_path)
    assert status["ok"] is False
    assert "cisa_kev=FAILED" in status["detail"]
    assert "boom" in status["detail"]
    assert "nvd=ok(5)" in status["detail"]


async def test_rerun_is_idempotent_zero_duplicates(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TASKS.md: idempotent re-runs — the zero-duplicate contract (ADR-016) holds
    across scheduled re-runs; every firing still logs its own run rows (honest log)."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"
    assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"

    dup = await _sql(
        ingest_db,
        "SELECT count(*) AS n FROM ("
        " SELECT external_ref FROM evidence WHERE external_ref LIKE 'p907:%'"
        " GROUP BY external_ref HAVING count(*) > 1) d",
    )
    assert dup[0]["n"] == 0, "re-runs must never duplicate evidence rows"
    total = await _sql(
        ingest_db,
        "SELECT count(*) AS n FROM evidence WHERE external_ref LIKE 'p907:%'",
    )
    assert total[0]["n"] == len(DAILY), "one row per connector, updated in place"

    runs = await _sql(
        ingest_db,
        "SELECT status::text AS status FROM collection_run"
        " WHERE connector = ANY($1)",
        list(DAILY),
    )
    assert len(runs) == 2 * len(DAILY), "two firings → two run rows per connector"
    assert all(r["status"] == "success" for r in runs)
    active = await _sql(
        ingest_db,
        "SELECT count(*) AS n FROM collection_run"
        " WHERE connector = ANY($1) AND status::text IN ('queued','running')",
        list(DAILY),
    )
    assert active[0]["n"] == 0, "no run may be left behind in a non-terminal state"


async def test_wait_deadline_is_bounded_and_fails_the_signal(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No worker drains the queue (dead-worker simulation): the wait loop must be
    deadline-bounded — never hang the cron job — and record TIMEOUT + ok=false."""
    import app.workers.ingest as ingest_mod

    monkeypatch.setattr(ingest_mod, "RUN_TIMEOUT_SECONDS", 2)
    monkeypatch.setattr(ingest_mod, "POLL_INTERVAL_SECONDS", 0.2)
    _patch_registry(monkeypatch, list(DAILY), fail=set())

    queue = ArqRedis.from_url(_redis_dsn())
    try:
        loop = asyncio.get_running_loop()
        started = loop.time()
        result = await scheduled_ingest(queue)
        elapsed = loop.time() - started
    finally:
        await queue.aclose()
    assert result == "scheduled-ingest:failed"
    assert elapsed < 30, f"the wait loop must be bounded (took {elapsed:.1f}s)"

    status = _status_file(tmp_path)
    assert status["ok"] is False
    assert "TIMEOUT" in status["detail"], status["detail"]


async def test_enqueue_failure_marks_row_failed_no_orphan_queued(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dead-redis contract (mirrors runs_service.trigger): an enqueue failure marks
    the queued row failed immediately — a dead redis must never orphan queued rows."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())

    async def _boom(*args: Any, **kwargs: Any) -> None:
        raise ConnectionError("redis down")

    queue = ArqRedis.from_url(_redis_dsn())
    monkeypatch.setattr(queue, "enqueue_job", _boom)
    try:
        result = await scheduled_ingest(queue)
    finally:
        await queue.aclose()
    assert result == "scheduled-ingest:failed"

    rows = await _sql(
        ingest_db,
        "SELECT status::text AS status, error_summary FROM collection_run"
        " WHERE connector = ANY($1)",
        list(DAILY),
    )
    assert len(rows) == len(DAILY)
    for r in rows:
        assert r["status"] == "failed", dict(r)
        assert "nqueue" in (r["error_summary"] or "").lower(), dict(r)
    status = _status_file(tmp_path)
    assert status["ok"] is False


async def test_unwritable_status_dir_never_kills_the_job(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-08 lesson (QA review 13): a status-write failure warns loudly but must never
    kill the ingestion loop — the legs still run and the job still reports their outcome."""
    ro = tmp_path / "ro-status"
    ro.mkdir()
    os.chmod(ro, stat.S_IRUSR | stat.S_IXUSR)  # 0500
    monkeypatch.setenv("INGEST_STATUS_DIR", str(ro))
    from app.core.config import get_settings

    get_settings.cache_clear()
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    try:
        result = await _run_with_worker(scheduled_ingest, None)
        assert result == "scheduled-ingest:ok", "legs ok → job reports the leg outcome"
    finally:
        os.chmod(ro, 0o755)
        get_settings.cache_clear()


# --------------------------------------------------------------------------- MISP gate


async def test_misp_leg_is_config_gated_default_off(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TASKS.md: MISP config-gated default-off — no MISP_URL/API_KEY ⇒ the leg is
    never scheduled (no run row); with both set (fake values, registry patched) it runs."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())

    # Default off: MISP unset (the autouse fixture guarantees it).
    assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"
    misp_rows = await _sql(
        ingest_db, "SELECT count(*) AS n FROM collection_run WHERE connector = 'misp'"
    )
    assert misp_rows[0]["n"] == 0, "MISP must not be scheduled when unconfigured"
    assert "misp=skipped(not configured)" in _status_file(tmp_path)["detail"]

    # Configured: the leg joins the daily plan (fake factory — no live MISP call).
    monkeypatch.setenv("MISP_URL", "https://misp.example.org")
    monkeypatch.setenv("MISP_API_KEY", "fake-key")
    import app.connectors.registry as registry_mod

    monkeypatch.setitem(
        registry_mod.REGISTRY,
        "misp",
        lambda engine: FakeIngestConnector(engine, "misp"),
    )
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"
    finally:
        get_settings.cache_clear()
    misp_rows = await _sql(
        ingest_db,
        "SELECT status::text AS status, trigger FROM collection_run"
        " WHERE connector = 'misp' ORDER BY started_at DESC LIMIT 1",
    )
    assert misp_rows[0]["status"] == "success"
    assert misp_rows[0]["trigger"] == "scheduled"
    assert "misp=ok(5)" in _status_file(tmp_path)["detail"]


# --------------------------------------------------------------------------- TAXII gate


def _fake_taxii_factory(constructed: list[str], n_objects: int = 3) -> Any:  # noqa: ANN401
    class FakeTaxiiClient:
        def __init__(self, base_url: str, **kwargs: Any) -> None:  # noqa: ANN401
            constructed.append(base_url)

        async def discover(self) -> dict[str, Any]:
            return {"title": "fake taxii", "collections": [{"id": "collection-1"}]}

        async def get_collection_objects(self, collection_id: str) -> list[dict[str, Any]]:
            return [{"id": f"indicator--{i}"} for i in range(n_objects)]

    return FakeTaxiiClient


async def test_taxii_leg_default_off_makes_zero_calls(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief contract: default OFF ⇒ ZERO TAXII calls (the client is never even built)."""
    import app.workers.ingest as ingest_mod

    constructed: list[str] = []
    monkeypatch.setattr(ingest_mod, "TaxiiClient", _fake_taxii_factory(constructed))
    _patch_registry(monkeypatch, list(DAILY), fail=set())

    assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"
    assert constructed == [], "TAXII client must never be constructed when the gate is off"
    assert "taxii=off" in _status_file(tmp_path)["detail"]


async def test_taxii_leg_enabled_pulls_and_reports_object_count(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Config-gated ON: discover → pull the configured (or first) collection → the
    object count lands in the status detail (persistence is deliberately out of scope —
    the TAXII client is a foundation with no collect() semantics, registry.py)."""
    import app.workers.ingest as ingest_mod

    constructed: list[str] = []
    monkeypatch.setattr(ingest_mod, "TaxiiClient", _fake_taxii_factory(constructed, 3))
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    monkeypatch.setenv("INGEST_TAXII_ENABLED", "true")
    monkeypatch.setenv("TAXII_URL", "https://taxii.example.org/api")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:ok"
    finally:
        get_settings.cache_clear()
    assert constructed == ["https://taxii.example.org/api"]
    detail = _status_file(tmp_path)["detail"]
    assert "taxii=ok(3 objects)" in detail, detail


async def test_taxii_enabled_without_url_fails_loudly(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enabled but misconfigured (no URL) is a leg failure — never a silent skip."""
    import app.workers.ingest as ingest_mod

    constructed: list[str] = []
    monkeypatch.setattr(ingest_mod, "TaxiiClient", _fake_taxii_factory(constructed))
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    monkeypatch.setenv("INGEST_TAXII_ENABLED", "true")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        assert await _run_with_worker(scheduled_ingest, None) == "scheduled-ingest:failed"
    finally:
        get_settings.cache_clear()
    assert constructed == []
    status = _status_file(tmp_path)
    assert status["ok"] is False
    assert "taxii=FAILED" in status["detail"]


# --------------------------------------------------------------------------- weekly ATT&CK


def _modified_bundle() -> bytes:
    """Fixture bundle + one version bump (T1566 → 9.9) + one brand-new technique (T8888)."""
    bundle = json.loads(FIXTURE.read_text())
    for obj in bundle["objects"]:
        refs = obj.get("external_references", [{}])
        if refs and refs[0].get("external_id") == "T1566":
            obj["x_mitre_version"] = "9.9"
    bundle["objects"].append(
        {
            "type": "attack-pattern",
            "name": "P9-07 Synthetic Technique",
            "x_mitre_version": "1.0",
            "x_mitre_deprecated": False,
            "kill_chain_phases": [{"phase_name": "execution"}],
            "x_mitre_platforms": ["Windows"],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T8888"}
            ],
        }
    )
    return json.dumps(bundle).encode()


async def _seed_catalog(ingest_db: str) -> None:
    """Seed the catalog with the UNMODIFIED fixture via the real connector + mock
    transport (the test_mitre_attack idiom — hermetic, no live fetch)."""

    def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN401
        return httpx.Response(200, content=FIXTURE.read_bytes())

    engine = _make_engine(ingest_db)
    try:
        connector = MitreAttackConnector(engine, transport=httpx.MockTransport(handler))
        await connector.collect()
    finally:
        await engine.dispose()


def _make_engine(db: str) -> Any:  # noqa: ANN401
    from sqlalchemy.ext.asyncio import create_async_engine

    return create_async_engine(dsn(db))


async def test_attack_weekly_delta_detection_and_idempotent_rerun(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The weekly leg re-ingests the PINNED version and records the technique delta
    (new/changed since the previous run) in the status detail. Re-running with the
    same bundle yields a zero delta — the ADR-015 idempotent re-ingest contract."""
    await _seed_catalog(ingest_db)

    import app.connectors.registry as registry_mod

    payload = _modified_bundle()

    def attack_factory(engine: AsyncEngine) -> MitreAttackConnector:
        def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN401
            return httpx.Response(200, content=payload)

        return MitreAttackConnector(engine, transport=httpx.MockTransport(handler))

    monkeypatch.setitem(registry_mod.REGISTRY, "mitre_attack", attack_factory)

    result = await _run_with_worker(scheduled_ingest_attack, None)
    assert result == "scheduled-ingest-attack:ok"

    rows = await _sql(
        ingest_db,
        "SELECT status::text AS status, trigger, records_ingested"
        " FROM collection_run WHERE connector = 'mitre_attack'",
    )
    assert len(rows) == 1
    assert rows[0]["status"] == "success" and rows[0]["trigger"] == "scheduled"

    status = _status_file(tmp_path)
    assert status["ok"] is True
    # Fixture has 3 techniques; the modified bundle adds T8888 and bumps T1566.
    assert "delta=+1 new ~1 changed" in status["detail"], status["detail"]

    t8888 = await _sql(
        ingest_db, "SELECT name FROM attack_technique WHERE technique_id = 'T8888'"
    )
    assert t8888 and t8888[0]["name"] == "P9-07 Synthetic Technique"
    v = await _sql(
        ingest_db, "SELECT stix_version FROM attack_technique WHERE technique_id = 'T1566'"
    )
    assert v[0]["stix_version"] == "9.9"

    # Idempotent pinned re-ingest: same bundle again → zero delta, still no duplicates.
    status_dir2 = tmp_path / "second"
    status_dir2.mkdir()
    from app.core.config import get_settings

    monkeypatch.setenv("INGEST_STATUS_DIR", str(status_dir2))
    get_settings.cache_clear()
    try:
        assert await _run_with_worker(scheduled_ingest_attack, None) == (
            "scheduled-ingest-attack:ok"
        )
    finally:
        get_settings.cache_clear()
    second = _status_file(status_dir2)
    assert "delta=+0 new ~0 changed" in second["detail"], second["detail"]
    count = await _sql(
        ingest_db, "SELECT count(*) AS n FROM attack_technique WHERE technique_id = 'T8888'"
    )
    assert count[0]["n"] == 1, "re-ingest must never duplicate catalog rows"


async def test_attack_weekly_failure_lands_in_status_file(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing ATT&CK leg FAILS the weekly signal with the run's error detail."""
    import app.connectors.registry as registry_mod

    def boom_factory(engine: AsyncEngine) -> FakeIngestConnector:  # noqa: ANN202
        return FakeIngestConnector(engine, "mitre_attack", fail=True)

    monkeypatch.setitem(registry_mod.REGISTRY, "mitre_attack", boom_factory)
    result = await _run_with_worker(scheduled_ingest_attack, None)
    assert result == "scheduled-ingest-attack:failed"
    status = _status_file(tmp_path)
    assert status["ok"] is False
    assert "mitre_attack=FAILED" in status["detail"]
    assert "boom" in status["detail"]


# --------------------------------------------------------------------------- arq ctx seam


def _arq_ctx(pool: ArqRedis) -> dict[str, Any]:
    """The EXACT ctx shape arq 0.28.0 hands cron coroutines (QA review 18 Probe 1).

    Source truth in the shipped arq: run_cron ENQUEUES the cron as a normal job
    (worker.py:754-767); run_job then computes ``ctx = {**self.ctx, **job_ctx}``
    (worker.py:582) — a DICT, not the pool — and calls
    ``function.coroutine(ctx, ...)`` (worker.py:595); the worker's pool is nested
    at ``ctx['redis']`` (worker.py:361). The key set below is the live probe's
    observed set.
    """
    return {
        "redis": pool,
        "job_id": "arq:qa18-remediation:1",
        "job_try": 1,
        "enqueue_time": datetime.now(UTC),
        "score": 0,
    }


async def test_jobs_under_real_arq_dict_ctx(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-18-01 regression (QA Probe 1's ATTACK leg as a test): both jobs MUST work
    when called with arq's real dict ctx. Pre-fix, _open_queue treated any non-None
    ctx as the queue → ``queue.enqueue_job`` →
    AttributeError: 'dict' object has no attribute 'enqueue_job'
    → caught per leg → every collection_run row failed + status ok=false."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())
    import app.connectors.registry as registry_mod

    monkeypatch.setitem(
        registry_mod.REGISTRY,
        "mitre_attack",
        lambda engine: FakeIngestConnector(engine, "mitre_attack"),
    )

    pool = ArqRedis.from_url(_redis_dsn())
    try:
        ctx = _arq_ctx(pool)
        result = await _run_with_worker(scheduled_ingest, ctx)
        assert result == "scheduled-ingest:ok", (
            f"the daily job must succeed under arq's real dict ctx: {result}"
        )
        rows = await _sql(
            ingest_db,
            "SELECT connector, status::text AS status, error_summary"
            " FROM collection_run WHERE connector = ANY($1)",
            list(DAILY),
        )
        assert len(rows) == len(DAILY)
        for r in rows:
            assert r["status"] == "success", dict(r)
            assert "AttributeError" not in (r["error_summary"] or ""), dict(r)
        daily = _status_file(tmp_path)
        assert daily["ok"] is True, daily["detail"]

        # The weekly leg — same _open_queue seam, same dict ctx.
        weekly_dir = tmp_path / "weekly"
        weekly_dir.mkdir()
        monkeypatch.setenv("INGEST_STATUS_DIR", str(weekly_dir))
        from app.core.config import get_settings

        get_settings.cache_clear()
        try:
            result_w = await _run_with_worker(scheduled_ingest_attack, ctx)
            assert result_w == "scheduled-ingest-attack:ok", result_w
            rows_w = await _sql(
                ingest_db,
                "SELECT status::text AS status, error_summary"
                " FROM collection_run WHERE connector = 'mitre_attack'",
            )
            assert len(rows_w) == 1 and rows_w[0]["status"] == "success", rows_w
            weekly = _status_file(weekly_dir)
            assert weekly["ok"] is True, weekly["detail"]
            assert "mitre_attack=ok(5)" in weekly["detail"], weekly["detail"]
        finally:
            get_settings.cache_clear()
    finally:
        await pool.aclose()


async def test_cron_fires_under_real_arq_worker_end_to_end(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-18-01 proof (QA Probe 1, CONTROL-equivalent — the tier the suite lacked):
    a REAL arq Worker, NOT a direct call. run_cron enqueues 'cron:scheduled_ingest'
    as a normal job; run_job hands the coroutine the dict ctx; the legs enqueue and
    drain; rows reach success; the status file publishes ok=true. Pre-fix, every
    firing here failed every leg (dict ctx treated as the queue).

    run_at_startup fires the cron once at boot; the hour/minute keep it from
    re-firing inside the test window (calculate_next jumps to the next 04:00)."""
    _patch_registry(monkeypatch, list(DAILY), fail=set())

    worker = Worker(
        functions=[run_collection],
        cron_jobs=[cron(scheduled_ingest, hour=4, minute=0, run_at_startup=True)],
        redis_settings=RedisSettings.from_dsn(_redis_dsn()),
        handle_signals=False,
        max_jobs=10,
    )
    task = asyncio.create_task(worker.async_run())
    try:
        status_path = tmp_path / INGEST_STATUS_FILE
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 60
        while not status_path.exists():
            if loop.time() > deadline:
                pytest.fail("the cron firing never published a status file (60s)")
            await asyncio.sleep(0.25)
        status = _status_file(tmp_path)
        assert status["ok"] is True, status["detail"]
        for name in DAILY:
            assert f"{name}=ok(5)" in status["detail"], status["detail"]
        rows = await _sql(
            ingest_db,
            "SELECT connector, status::text AS status, trigger"
            " FROM collection_run WHERE connector = ANY($1)",
            list(DAILY),
        )
        assert {r["connector"] for r in rows} == set(DAILY)
        for r in rows:
            assert r["status"] == "success", dict(r)
            assert r["trigger"] == "scheduled", dict(r)
    finally:
        await worker.close()  # waits for the running jobs to finish
        with contextlib.suppress(asyncio.CancelledError):
            await task
        # The firing completed cleanly — arq recorded no failed job.
        assert worker.jobs_failed == 0


# --------------------------------------------------------------------------- kill observability


async def test_arq_kill_mid_wait_publishes_observable_failure(
    ingest_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-18-02 (QA Probe 2 reproduced against the fixed code): a real arq Worker
    whose job timeout is BELOW the internal deadline kills the firing MID-WAIT
    (CancelledError inside _await_runs's sleep — the kill lands before any status
    publish). The kill must still produce an OBSERVABLE failure: the status file
    gets ok=false with a KILLED token — never a silent cancel that leaves the
    previous firing's ok=true file serving PASS for up to 48h.

    Against current code this cannot pass: the kill lands silently (no handler,
    no publish — no status file at all), and pre-F-18-01 the legs never even
    reached the wait (dict-ctx enqueue failure). The internal deadline is kept
    far beyond the kill so the kill provably lands mid-wait."""
    import app.connectors.registry as registry_mod
    import app.workers.ingest as ingest_mod

    # Internal deadline far beyond arq's kill → the kill lands mid-wait, not via
    # the internal TIMEOUT path (which test_wait_deadline_is_bounded covers).
    monkeypatch.setattr(ingest_mod, "RUN_TIMEOUT_SECONDS", 120)
    monkeypatch.setattr(ingest_mod, "POLL_INTERVAL_SECONDS", 0.2)

    class SlowConnector:
        """One leg whose run_collection job stays RUNNING past the kill, so the
        cron job is inside _await_runs when arq cancels it. Bounded so the worker
        closes cleanly after the assertion."""

        name = "cisa_kev"

        def __init__(self, engine: AsyncEngine) -> None:
            self._engine = engine

        async def collect(self) -> int:
            await asyncio.sleep(8)
            return 1

    monkeypatch.setitem(
        registry_mod.REGISTRY, "cisa_kev", lambda engine: SlowConnector(engine)
    )
    _patch_registry(monkeypatch, ["cisa_advisories", "nvd", "epss"], fail=set())

    worker = Worker(
        functions=[run_collection],
        # timeout=1 < internal deadline (120s): arq kills the firing at ~1s,
        # mid-wait. hour/minute keep the cron from re-firing in the test window.
        cron_jobs=[cron(scheduled_ingest, hour=4, minute=0, run_at_startup=True, timeout=1)],
        redis_settings=RedisSettings.from_dsn(_redis_dsn()),
        handle_signals=False,
        max_jobs=10,
    )
    task = asyncio.create_task(worker.async_run())
    try:
        status_path = tmp_path / INGEST_STATUS_FILE
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 20
        while not status_path.exists():
            if loop.time() > deadline:
                pytest.fail(
                    "the killed firing published no status file — silent cancel "
                    "(F-18-02: an arq-killed firing must surface ok=false, not die "
                    "silently leaving the previous ok=true file serving PASS)"
                )
            await asyncio.sleep(0.25)
        status = _status_file(tmp_path)
        assert status["ok"] is False, status["detail"]
        assert "KILLED" in status["detail"], status["detail"]
    finally:
        await worker.close()  # waits for the slow run_collection to finish
        with contextlib.suppress(asyncio.CancelledError):
            await task


# --------------------------------------------------------------------------- heartbeat


async def test_worker_heartbeat_green_with_ingest_crons_registered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P9-05 signal contract: with the P9-07 crons registered, the worker still
    refreshes arq:queue:health-check (TTL = health_check_interval + 1 via psetex —
    arq's main loop, independent of cron firing). INGEST_ENABLED=false so a cron
    that happens to coincide with the test window is a no-op."""
    from redis.asyncio import Redis

    monkeypatch.setenv("INGEST_ENABLED", "false")
    from app.core.config import get_settings

    get_settings.cache_clear()

    worker = Worker(
        functions=[run_collection],
        cron_jobs=[
            cron(maintain_partitions, hour=3, minute=15),
            cron(scheduled_ingest, hour=4, minute=0),
            cron(scheduled_ingest_attack, weekday=0, hour=4, minute=30),
        ],
        redis_settings=RedisSettings.from_dsn(_redis_dsn()),
        handle_signals=False,
        max_jobs=10,
    )
    task = asyncio.create_task(worker.async_run())
    try:
        # arq sets the heartbeat on the first main-loop iteration (TTL interval+1).
        await asyncio.sleep(2.5)
        r = Redis.from_url(_redis_dsn())
        try:
            ttl = await r.ttl("arq:queue:health-check")
        finally:
            await r.aclose()
        assert ttl is not None and 0 < ttl <= 3602, (
            f"heartbeat must be alive with TTL in (0, interval+1]: got {ttl}"
        )
    finally:
        await worker.close()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        r = Redis.from_url(_redis_dsn())
        await r.delete("arq:queue:health-check")
        await r.aclose()
