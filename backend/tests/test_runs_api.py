"""P3-07 ingestion health API (integration tier).

GET /collection-runs lists the connector execution log (status, counts, bounded error
summaries) for every authenticated role; POST /collection-runs/{name}/trigger is admin-only
and writes a trigger='manual' run through the sanctioned runner. GET /sources exposes source
reliability so it can surface wherever ingested records do. Unknown connector → 404;
connector lacking required config → 409 (never a silent no-op).
"""

from __future__ import annotations

from collections.abc import Iterator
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


async def test_trigger_success_writes_manual_run_and_audits(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status"] == "success"
        assert body["records_ingested"] == 5

    rows = await _sql(
        runs_db,
        "SELECT status, trigger, records_ingested FROM collection_run WHERE connector='fake'",
    )
    assert len(rows) == 1
    assert rows[0]["status"] == "success" and rows[0]["trigger"] == "manual"
    audit = await _sql(
        runs_db,
        "SELECT action FROM audit_log WHERE target_type='collection_run'"
        " AND action='connector.trigger'",
    )
    assert audit


async def test_trigger_connector_failure_recorded_not_raised(
    runs_db: str, app, monkeypatch: pytest.MonkeyPatch  # type: ignore[no-untyped-def]
) -> None:
    _patch_registry(monkeypatch, lambda engine: FakeConnector(engine, fail=True))
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/collection-runs/fake/trigger", cookies=cookies, headers=hdrs
        )
        # The request succeeded (the run happened); the job's failure is in its payload.
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status"] == "failed"
        assert "boom" in (body.get("error_summary") or "")

    rows = await _sql(
        runs_db,
        "SELECT status FROM collection_run WHERE connector='fake' ORDER BY started_at DESC",
    )
    assert rows[0]["status"] == "failed"


async def test_trigger_requires_csrf(app) -> None:  # type: ignore[no-untyped-def]
    cookies, _ = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post("/api/v1/collection-runs/fake/trigger", cookies=cookies)
        assert resp.status_code == 403
