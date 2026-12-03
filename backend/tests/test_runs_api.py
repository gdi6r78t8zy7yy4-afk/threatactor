"""P3-07 ingestion health API (integration tier).

GET /collection-runs lists the connector execution log (status, counts, bounded error
summaries) for every authenticated role; POST /collection-runs/{name}/trigger is admin-only
and writes a trigger='manual' run through the sanctioned runner. GET /sources exposes source
reliability so it can surface wherever ingested records do. Unknown connector → 404;
connector lacking required config → 409 (never a silent no-op).
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_runs"

USERS: list[tuple[str, str, str, str]] = [
    ("runs-admin@acme.example", "Runs-Admin-Pw1!", "admin", "GREEN"),
    ("runs-analyst@acme.example", "Runs-Analyst-Pw1!", "analyst", "AMBER"),
    ("runs-reader@acme.example", "Runs-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def runs_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _runs_env(monkeypatch: pytest.MonkeyPatch, runs_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/11",
    )


@pytest.fixture(autouse=True)
async def _runs_clean(_runs_env: None, runs_db: str) -> AsyncIterator[None]:
    """P8-07: queued triggers leave DB rows AND arq jobs behind — neither may leak across tests."""
    from redis.asyncio import Redis

    await _sql(
        runs_db,
        # collection_run has no child FKs — deleting fake rows keeps per-test row counts exact.
        "DELETE FROM collection_run WHERE connector='fake'"
        # text cast: works before the 'queued' enum value exists (migration 0024) and after.
        " AND status::text IN ('queued','running')",
    )
    r = Redis.from_url(
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/11"
    )
    await r.flushdb()  # db 11 is dedicated to these tests
    await r.aclose()
    yield


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"runs-{role}@acme.example"
    pw = {"admin": "Runs-Admin-Pw1!", "analyst": "Runs-Analyst-Pw1!",
          "reader": "Runs-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://runs.test") as ac:
        resp = await ac.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies, {"X-CSRF-Token": cookies["csrf_token"]}


def _client(app):  # type: ignore[no-untyped-def]
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://runs.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


class FakeConnector:
    """Duck-typed connector: the runner only needs .name and async collect()."""

    name = "fake"

    def __init__(self, engine: Any, fail: bool = False) -> None:  # noqa: ANN401
        self.engine = engine
        self.fail = fail

    async def collect(self) -> int:
        if self.fail:
            raise RuntimeError("boom")
        return 5


def _patch_registry(monkeypatch: pytest.MonkeyPatch, factory: Any) -> None:  # noqa: ANN401
    import app.connectors.registry as registry_mod

    monkeypatch.setitem(registry_mod.REGISTRY, "fake", factory)


# --------------------------------------------------------------------------- listing


async def test_list_runs_newest_first_with_fields_and_filters(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    await _sql(
        runs_db,
        "INSERT INTO collection_run (connector, status, started_at, finished_at,"
        " records_ingested, error_summary, trigger) VALUES"
        " ('mitre_attack', 'success', now() - interval '2 hours', now() - interval '1 hour',"
        "   840, NULL, 'scheduled'),"
        " ('cisa_kev', 'failed', now() - interval '1 hour', now(), 0,"
        "   'TimeoutError: read timed out', 'scheduled')",
    )
    cookies, _hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/collection-runs", cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        names = [r["connector"] for r in body["items"]]
        assert "cisa_kev" in names and "mitre_attack" in names
        # newest first
        assert names.index("cisa_kev") < names.index("mitre_attack")
        failed = next(r for r in body["items"] if r["connector"] == "cisa_kev")
        assert failed["status"] == "failed"
        assert "timed out" in (failed["error_summary"] or "")
        assert isinstance(failed["records_ingested"], int)
        assert failed["started_at"] and "connectors" in body

        resp2 = await ac.get(
            "/api/v1/collection-runs", params={"status": "success"}, cookies=cookies
        )
        assert resp2.status_code == 200
        assert all(r["status"] == "success" for r in resp2.json()["items"])


async def test_all_roles_read_runs_and_sources(
    runs_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    await _sql(
        runs_db,
        "INSERT INTO source (publisher, kind, reliability, credibility)"
        " VALUES ('CISA', 'government', 'B', '2')",
    )
    for role in ("reader", "analyst", "admin"):
        cookies, _ = await _login(app, role)
        async with _client(app) as ac:
            assert (await ac.get("/api/v1/collection-runs", cookies=cookies)).status_code == 200
            resp = await ac.get("/api/v1/sources", cookies=cookies)
            assert resp.status_code == 200, resp.text
            pubs = [s["publisher"] for s in resp.json()["items"]]
            assert "CISA" in pubs


# --------------------------------------------------------------------------- trigger RBAC


async def test_trigger_denied_for_non_admin_and_audited(
    runs_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    for role in ("reader", "analyst"):
        cookies, hdrs = await _login(app, role)
        async with _client(app) as ac:
            resp = await ac.post(
                "/api/v1/collection-runs/mitre_attack/trigger", cookies=cookies, headers=hdrs
            )
            assert resp.status_code == 403, resp.text
    # Denials are audited at the authorisation layer (deps.require_roles → authz.denied).
    rows = await _sql(
        runs_db,
        "SELECT actor_user_id FROM audit_log WHERE action='authz.denied'"
        " AND target_id LIKE '%/collection-runs/%/trigger%'",
    )
    assert len(rows) >= 2, "both denied trigger attempts must be audited"


async def test_trigger_unknown_connector_404(app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/no_such_connector/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 404
        assert resp.json()["error"]["code"] == "not_found"


async def test_trigger_not_configured_409(
    app, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.connectors.registry as registry_mod

    def boom(engine: Any) -> Any:  # noqa: ANN401
        raise registry_mod.ConnectorNotConfiguredError("MISP_URL/MISP_API_KEY not set")

    monkeypatch.setitem(registry_mod.REGISTRY, "unconfigured", boom)
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/unconfigured/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "conflict"


# --------------------------------------------------------------------------- trigger execution


async def test_trigger_returns_202_queued_row_without_executing(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """KI-016: trigger must ENQUEUE (202 + queued row), never collect inline."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 202, resp.text
        body = resp.json()
        assert body["status"] == "queued"
        assert body["records_ingested"] == 0

    rows = await _sql(
        runs_db,
        "SELECT status, trigger, records_ingested FROM collection_run WHERE connector='fake'",
    )
    assert len(rows) == 1
    # No inline execution: the row is still queued, nothing collected.
    assert rows[0]["status"] == "queued" and rows[0]["trigger"] == "manual"
    assert rows[0]["records_ingested"] == 0
    audit = await _sql(
        runs_db,
        "SELECT action FROM audit_log WHERE target_type='collection_run'"
        " AND action='connector.trigger'",
    )
    assert audit


async def test_duplicate_trigger_while_active_409(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """One active (queued/running) run per connector — second trigger is a clean 409."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        first = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert first.status_code == 202, first.text
        second = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert second.status_code == 409, second.text

    rows = await _sql(runs_db, "SELECT status FROM collection_run WHERE connector='fake'")
    assert len(rows) == 1, f"duplicate trigger must not mint a second row: {rows}"


async def test_concurrent_triggers_single_winner(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """Race two triggers — advisory-lock dedup must yield exactly one 202 and one 409."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))
    cookies, hdrs = await _login(app, "admin")

    async def _fire(ac):  # type: ignore[no-untyped-def]
        r = await ac.post("/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs)
        return r.status_code

    async with _client(app) as ac:
        codes = sorted(await asyncio.gather(_fire(ac), _fire(ac)))
    assert codes == [202, 409], f"advisory-lock dedup lost the race: {codes}"
    rows = await _sql(
        runs_db, "SELECT status FROM collection_run WHERE connector='fake'"
        " AND status::text IN ('queued','running')"
    )
    assert len(rows) == 1


async def test_trigger_queue_failure_marks_row_failed(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """If enqueue fails the queued row must NOT linger — mark failed and surface 503."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))

    async def _boom(*args: Any, **kwargs: Any) -> None:
        raise ConnectionError("redis down")

    monkeypatch.setattr(app.state.queue, "enqueue_job", _boom)
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 503, resp.text

    rows = await _sql(
        runs_db, "SELECT status, error_summary FROM collection_run WHERE connector='fake'"
    )
    assert len(rows) == 1 and rows[0]["status"] == "failed"
    assert "enqueue" in (rows[0]["error_summary"] or "").lower()


# ----------------------------------------------------- worker executes queued runs (end-to-end)


def _redis_url() -> str:
    return (
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/11"
    )


async def _await_terminal(db: str, connector: str, timeout: float = 30.0) -> Any:  # noqa: ANN401
    """Poll until the newest run for `connector` leaves queued/running (real worker writes it)."""
    deadline = time.monotonic() + timeout
    while True:
        rows = await _sql(
            db,
            "SELECT status, records_ingested, error_summary FROM collection_run"
            " WHERE connector=$1 ORDER BY started_at DESC LIMIT 1",
            connector,
        )
        if rows and rows[0]["status"] not in ("queued", "running"):
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"run for {connector} never reached terminal state: {rows}")
        await asyncio.sleep(0.25)


async def _drain_with_real_worker(app, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    """Run the REAL arq worker in-process against test redis — enqueue→execute→DB round trip."""
    from arq.connections import RedisSettings
    from arq.worker import Worker

    from app.workers.jobs import run_collection

    worker = Worker(
        functions=[run_collection],
        redis_settings=RedisSettings.from_dsn(_redis_url()),
        handle_signals=False,
        max_jobs=10,
    )
    task = asyncio.create_task(worker.async_run())  # arq's sanctioned in-process entry point
    try:
        await _await_terminal(TEST_DB, "fake")  # close() waits for the running job to finish
    finally:
        await worker.close()  # signals the loop; async_run exits via CancelledError — expected
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_queued_run_executes_end_to_end_by_worker(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """Acceptance core: API enqueues; worker adopts the queued row and drives it to success."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 202, resp.text

    await _drain_with_real_worker(app, monkeypatch)
    row = await _await_terminal(runs_db, "fake")
    assert row["status"] == "success", f"worker did not finish the run: {dict(row)}"
    assert row["records_ingested"] == 5


async def test_queued_run_failure_recorded_by_worker(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    """Connector blow-ups now surface in the run row (worker-side), not the HTTP response."""
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine, fail=True))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 202, resp.text

    await _drain_with_real_worker(app, monkeypatch)
    row = await _await_terminal(runs_db, "fake")
    assert row["status"] == "failed"
    assert "boom" in (row["error_summary"] or "")


async def test_trigger_requires_csrf(app) -> None:  # type: ignore[no-untyped-def]
    cookies, _ = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post("/api/v1/collection-runs/fake/trigger", cookies=cookies)
        assert resp.status_code == 403
