"""P5-04 Widget registry + per-user dashboard layout (integration tier).

Layouts persist server-side so a dashboard survives browser changes and can be validated at
the API boundary: every widget_key must exist in the registry, sizes stay inside grid bounds.
Optimistic concurrency (version int) prevents two tabs silently clobbering each other — a
stale write is refused with 409 rather than last-write-wins.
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

TEST_DB = "threatactors_dashboard"

USERS: list[tuple[str, str, str, str]] = [
    ("dash-admin@acme.example", "Dash-Admin-Pw1!", "admin", "GREEN"),
    ("dash-analyst@acme.example", "Dash-Analyst-Pw1!", "analyst", "AMBER"),
    ("dash-reader@acme.example", "Dash-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def dash_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _dash_env(monkeypatch: pytest.MonkeyPatch, dash_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(dash_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/17",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"dash-{role}@acme.example"
    pw = {"admin": "Dash-Admin-Pw1!", "analyst": "Dash-Analyst-Pw1!",
          "reader": "Dash-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://dash.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://dash.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


def _tile(key: str, x: int = 0, y: int = 0, w: int = 4, h: int = 3) -> dict[str, Any]:
    return {"widget_key": key, "x": x, "y": y, "w": w, "h": h}


# --------------------------------------------------------------------------- registry


async def test_widget_registry_seeded_and_readable(dash_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, _ = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/widgets", cookies=cookies)
        assert resp.status_code == 200, resp.text
        items = {w["key"]: w for w in resp.json()["items"]}

    # Core widgets the dashboard UI will render — seeded by migration, not by app boot.
    assert {"collection-status", "pending-edges", "recent-campaigns", "top-actors"} <= set(items)
    for w in items.values():
        assert w["schema_version"] >= 1 and isinstance(w["config"], dict)


async def test_widget_registry_seeds_backup_status(dash_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """P9-05b: the backup-status widget is in the SERVER catalogue (tile path + dropdown).

    Until seeded, the frontend renders a pinned admin-only card as a stopgap; once the
    catalogue serves the key the pinned card steps aside and the standard grid-widget path
    takes over (pinned by the frontend's "when the server catalogue serves backup-status"
    test). The catalogue has no role column — visibility gating for admins is client-side
    + the endpoint's own admin-only 403 (KI-028 records the residual).
    """
    cookies, _ = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/widgets", cookies=cookies)
        assert resp.status_code == 200, resp.text
    items = {w["key"]: w for w in resp.json()["items"]}
    assert "backup-status" in items, "widget_definition missing the backup-status seed (P9-05b)"
    assert items["backup-status"]["title"] == "Backup Status"


# --------------------------------------------------------------------------- layout lifecycle


async def test_layout_roundtrip_and_optimistic_concurrency(dash_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")

    async with _client(app) as ac:
        empty = await ac.get("/api/v1/dashboard/layout", cookies=cookies)
        assert empty.status_code == 200, empty.text
        body = empty.json()
        assert body["layout"] == [] and body["version"] == 0

        put1 = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("collection-status"), _tile("pending-edges", x=4)],
                  "expected_version": 0},
        )
        assert put1.status_code == 200, put1.text
        assert put1.json()["version"] == 1 and len(put1.json()["layout"]) == 2

        # Stale version → refused outright; no silent last-write-wins.
        stale = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("top-actors")], "expected_version": 0},
        )
        assert stale.status_code == 409

        ok2 = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("top-actors")], "expected_version": 1},
        )
        assert ok2.status_code == 200 and ok2.json()["version"] == 2

    audit = await _sql(
        dash_db, "SELECT action FROM audit_log WHERE target_type='dashboard_layout'"
    )
    assert len(audit) >= 2


async def test_layout_validation_rejects_bad_tiles(dash_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")

    async with _client(app) as ac:
        cur = (await ac.get("/api/v1/dashboard/layout", cookies=cookies)).json()["version"]

        unknown = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("no-such-widget")], "expected_version": cur},
        )
        assert unknown.status_code == 422 and "widget" in unknown.text.lower()

        oversized = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("top-actors", w=13)], "expected_version": cur},
        )
        assert oversized.status_code == 422

        negative = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("top-actors", x=-1)], "expected_version": cur},
        )
        assert negative.status_code == 422

        dup = await ac.put(
            "/api/v1/dashboard/layout", cookies=cookies, headers=hdrs,
            json={"layout": [_tile("top-actors"), _tile("top-actors", x=6)],
                  "expected_version": cur},
        )
        assert dup.status_code == 422

        # Nothing was persisted by any rejected write.
        after = (await ac.get("/api/v1/dashboard/layout", cookies=cookies)).json()
        assert after["version"] == cur


async def test_layout_is_self_scoped(dash_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a_cookies, _ = await _login(app, "analyst")
    r_cookies, r_hdrs = await _login(app, "reader")

    async with _client(app) as ac:
        av = (await ac.get("/api/v1/dashboard/layout", cookies=a_cookies)).json()["version"]
        assert av >= 2  # written by the lifecycle test above

        # Reader's own layout is untouched by analyst writes — no cross-user bleed.
        rv = await ac.get("/api/v1/dashboard/layout", cookies=r_cookies)
        assert rv.json()["layout"] == [] and rv.json()["version"] == 0

        put = await ac.put(
            "/api/v1/dashboard/layout", cookies=r_cookies, headers=r_hdrs,
            json={"layout": [_tile("recent-campaigns")], "expected_version": 0},
        )
        assert put.status_code == 200 and len(put.json()["layout"]) == 1
