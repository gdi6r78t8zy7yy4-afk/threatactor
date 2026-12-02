"""P4-02 Campaign domain (integration tier).

Campaigns group actors; names are unique case-insensitively. Links carry a note and who added
them (provenance). No hard delete of campaigns — only archive via is_active; links can be
removed. Analyst/admin write, all roles read; mutations audited.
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

TEST_DB = "threatactors_campaigns"

USERS: list[tuple[str, str, str, str]] = [
    ("camp-admin@acme.example", "Camp-Admin-Pw1!", "admin", "GREEN"),
    ("camp-analyst@acme.example", "Camp-Analyst-Pw1!", "analyst", "AMBER"),
    ("camp-reader@acme.example", "Camp-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def camp_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _camp_env(monkeypatch: pytest.MonkeyPatch, camp_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/9",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"camp-{role}@acme.example"
    pw = {"admin": "Camp-Admin-Pw1!", "analyst": "Camp-Analyst-Pw1!",
          "reader": "Camp-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://camp.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://camp.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


# --------------------------------------------------------------------------- CRUD


async def test_create_update_list_detail_with_linked_actors(camp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(camp_db, "Campaign Linked Actor")
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs,
            json={"name": "Operation Nightfall", "description": "targeted banking sector"},
        )
        assert created.status_code == 201, created.text
        camp = created.json()
        assert camp["is_active"] is True
        assert camp["created_by"] is not None

        linked = await ac.post(
            f"/api/v1/campaigns/{camp['id']}/actors", cookies=cookies, headers=hdrs,
            json={"actor_id": actor, "note": "victimology overlap"},
        )
        assert linked.status_code == 201, linked.text

        patched = await ac.patch(
            f"/api/v1/campaigns/{camp['id']}", cookies=cookies, headers=hdrs,
            json={"description": "updated scope", "is_active": False},
        )
        assert patched.status_code == 200, patched.text
        assert patched.json()["is_active"] is False

        got = await ac.get(f"/api/v1/campaigns/{camp['id']}", cookies=cookies)
        assert got.status_code == 200
        detail = got.json()
        assert detail["description"] == "updated scope"
        actors = detail["actors"]
        assert [a["id"] for a in actors] == [actor]
        assert actors[0]["note"] == "victimology overlap"

        lst = await ac.get("/api/v1/campaigns", cookies=cookies)
        assert lst.status_code == 200
        names = {c["name"] for c in lst.json()["items"]}
        assert "Operation Nightfall" in names

    audit = await _sql(camp_db, "SELECT action FROM audit_log WHERE target_type='campaign'")
    actions = {r["action"] for r in audit}
    assert {"campaign.created", "campaign.updated", "campaign.actor_linked"} <= actions


async def test_name_unique_case_insensitive(camp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        r1 = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs,
            json={"name": "Unique Night Campaign"},
        )
        assert r1.status_code == 201, r1.text
        r2 = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs,
            json={"name": "unique NIGHT campaign"},
        )
        assert r2.status_code == 409


async def test_link_unknown_actor_404_unknown_campaign_404_duplicate_409(
    camp_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    actor = await _seed_actor(camp_db, "Link Boundary Actor")
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        camp_r = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs, json={"name": "Boundary Camp"}
        )
        camp_id = camp_r.json()["id"]

        bogus_actor = "00000000-0000-0000-0000-000000000001"
        r = await ac.post(
            f"/api/v1/campaigns/{camp_id}/actors", cookies=cookies, headers=hdrs,
            json={"actor_id": bogus_actor},
        )
        assert r.status_code == 404

        bogus_camp = "00000000-0000-0000-0000-000000000002"
        r2 = await ac.post(
            f"/api/v1/campaigns/{bogus_camp}/actors", cookies=cookies, headers=hdrs,
            json={"actor_id": actor},
        )
        assert r2.status_code == 404

        body = {"actor_id": actor}
        ok = await ac.post(
            f"/api/v1/campaigns/{camp_id}/actors", cookies=cookies, headers=hdrs, json=body
        )
        assert ok.status_code == 201, ok.text
        dup = await ac.post(
            f"/api/v1/campaigns/{camp_id}/actors", cookies=cookies, headers=hdrs, json=body
        )
        assert dup.status_code == 409

        # Unlink then relink is allowed (links are removable, not tombstoned).
        dele = await ac.delete(
            f"/api/v1/campaigns/{camp_id}/actors/{actor}", cookies=cookies, headers=hdrs
        )
        assert dele.status_code == 204
        again = await ac.post(
            f"/api/v1/campaigns/{camp_id}/actors", cookies=cookies, headers=hdrs, json=body
        )
        assert again.status_code == 201, again.text


async def test_campaigns_cannot_be_hard_deleted(camp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """Archive is the only removal path — no DELETE verb on campaigns."""
    cookies, hdrs = await _login(app, "admin")
    async with _client(app) as ac:
        camp_r = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs, json={"name": "Undeletable Camp"}
        )
        camp_id = camp_r.json()["id"]
        dele = await ac.delete(f"/api/v1/campaigns/{camp_id}", cookies=cookies, headers=hdrs)
        assert dele.status_code == 405
        got = await ac.get(f"/api/v1/campaigns/{camp_id}", cookies=cookies)
        assert got.status_code == 200


async def test_reader_can_read_but_not_write(camp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        got = await ac.get("/api/v1/campaigns", cookies=cookies)
        assert got.status_code == 200
        post = await ac.post(
            "/api/v1/campaigns", cookies=cookies, headers=hdrs, json={"name": "Reader Camp"}
        )
        assert post.status_code == 403
