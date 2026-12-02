"""P2-03 actor CRUD + search API (integration tier).

RBAC matrix behaviour, error envelope codes, cursor pagination, trgm free-text search over
name+aliases, sub-resource management with provenance, archive-not-delete semantics and
audit hooks. Red-first until the actors router exists.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_actors_api"

USERS: list[tuple[str, str, str, str]] = [
    ("actors-admin@acme.example", "Actors-Admin-Pw1!", "admin", "GREEN"),
    ("actors-analyst@acme.example", "Actors-Analyst-Pw1!", "analyst", "AMBER"),
    ("actors-reader@acme.example", "Actors-Reader-Pw1!", "reader", "CLEAR"),
]


def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:
    async def run() -> list[asyncpg.Record]:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            return list(await conn.fetch(stmt, *args))
        finally:
            await conn.close()

    return asyncio.run(run())


@pytest.fixture(scope="module")
def actors_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _actors_env(monkeypatch: pytest.MonkeyPatch, actors_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/14",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"actors-{role}@acme.example"
    pw = {"admin": "Actors-Admin-Pw1!", "analyst": "Actors-Analyst-Pw1!",
          "reader": "Actors-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://actors.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://actors.test")


async def _create_actor(client, cookies, headers, name: str, description: str | None = None):  # type: ignore[no-untyped-def]
    body: dict[str, Any] = {"name": name}
    if description is not None:
        body["description"] = description
    return await client.post("/api/v1/actors", json=body, cookies=cookies, headers=headers)


# --------------------------------------------------------------------------- authn / RBAC


async def test_list_requires_auth(app) -> None:  # type: ignore[no-untyped-def]
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/actors")
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "authentication_required"


async def test_reader_cannot_create_actor(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await _create_actor(ac, cookies, headers, "Denied Actor")
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "permission_denied"


async def test_reader_can_list_and_read(app) -> None:  # type: ignore[no-untyped-def]
    acookies, aheaders = await _login(app, "analyst")
    rcookies, _ = await _login(app, "reader")
    async with _client(app) as ac:
        created = await _create_actor(ac, acookies, aheaders, "Readable Actor")
        assert created.status_code == 201
        aid = created.json()["id"]
        resp = await ac.get(f"/api/v1/actors/{aid}", cookies=rcookies)
    assert resp.status_code == 200
    assert resp.json()["name"] == "Readable Actor"


# --------------------------------------------------------------------------- create / conflict


async def test_create_returns_actor_and_conflicts_case_insensitive(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        first = await _create_actor(ac, cookies, headers, "Borrowed Trousers", description="test")
        assert first.status_code == 201
        data = first.json()
        assert data["name"] == "Borrowed Trousers" and data["is_active"] is True
        dup = await _create_actor(ac, cookies, headers, "borrowed trousers")
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "conflict"


async def test_create_rejects_blank_name(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await _create_actor(ac, cookies, headers, "   ")
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "validation_error"


# --------------------------------------------------------------------------- detail + sub-resources


async def test_subresource_lifecycle(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        aid = (await _create_actor(ac, cookies, headers, "Full Lifecycle Actor")).json()["id"]

        alias = await ac.post(
            f"/api/v1/actors/{aid}/aliases",
            json={"alias": "APT-Cyclops", "source_name": "Internal note 2026-05"},
            cookies=cookies, headers=headers,
        )
        assert alias.status_code == 201

        no_prov = await ac.post(
            f"/api/v1/actors/{aid}/aliases", json={"alias": "NoSource"},
            cookies=cookies, headers=headers,
        )
        assert no_prov.status_code == 422

        dup_alias = await ac.post(
            f"/api/v1/actors/{aid}/aliases",
            json={"alias": "APT-Cyclops", "source_name": "Other"},
            cookies=cookies, headers=headers,
        )
        assert dup_alias.status_code == 409

        ext = await ac.post(
            f"/api/v1/actors/{aid}/external-ids",
            json={"scheme": "mitre-attack", "value": "G9999"},
            cookies=cookies, headers=headers,
        )
        assert ext.status_code == 201

        bad_mot = await ac.post(
            f"/api/v1/actors/{aid}/motivations",
            json={"motivation": "money", "status": "obviously"},
            cookies=cookies, headers=headers,
        )
        assert bad_mot.status_code == 422

        mot = await ac.post(
            f"/api/v1/actors/{aid}/motivations",
            json={"motivation": "financial_gain", "status": "assessed",
                  "rationale": "crypto theft"},
            cookies=cookies, headers=headers,
        )
        assert mot.status_code == 201

        tgt = await ac.post(
            f"/api/v1/actors/{aid}/targets",
            json={"target_kind": "sector", "value": "finance"},
            cookies=cookies, headers=headers,
        )
        assert tgt.status_code == 201

        cap = await ac.post(
            f"/api/v1/actors/{aid}/capabilities",
            json={"name": "spear-phishing", "tier_confidence": "assessed"},
            cookies=cookies, headers=headers,
        )
        assert cap.status_code == 201

        detail = await ac.get(f"/api/v1/actors/{aid}", cookies=cookies)
        body = detail.json()
        assert [a["alias"] for a in body["aliases"]] == ["APT-Cyclops"]
        assert body["aliases"][0]["source_name"] == "Internal note 2026-05"
        assert body["external_ids"][0]["value"] == "G9999"
        assert body["motivations"][0]["status"] == "assessed"
        assert body["targets"][0]["value"] == "finance"
        assert body["capabilities"][0]["tier_confidence"] == "assessed"

        alias_id = body["aliases"][0]["id"]
        dele = await ac.delete(
            f"/api/v1/actors/{aid}/aliases/{alias_id}", cookies=cookies, headers=headers
        )
        assert dele.status_code == 204
        detail2 = await ac.get(f"/api/v1/actors/{aid}", cookies=cookies)
    assert detail2.json()["aliases"] == []


async def test_subresource_on_unknown_actor_is_404(app) -> None:  # type: ignore[no-untyped-def]
    import uuid

    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{uuid.uuid4()}/aliases",
            json={"alias": "Ghost", "source_name": "Nowhere"},
            cookies=cookies, headers=headers,
        )
    assert resp.status_code == 404


# --------------------------------------------------------------------------- update / archive


async def test_patch_update_and_conflict(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        a1 = (await _create_actor(ac, cookies, headers, "Patch Target")).json()["id"]
        await _create_actor(ac, cookies, headers, "Existing Name")

        ok = await ac.patch(
            f"/api/v1/actors/{a1}", json={"description": "updated"},
            cookies=cookies, headers=headers,
        )
        assert ok.status_code == 200 and ok.json()["description"] == "updated"

        clash = await ac.patch(
            f"/api/v1/actors/{a1}", json={"name": "existing name"},
            cookies=cookies, headers=headers,
        )
        assert clash.status_code == 409


async def test_archive_is_admin_only_and_excludes_from_default_list(app) -> None:  # type: ignore[no-untyped-def]
    acookies, aheaders = await _login(app, "analyst")
    rcookies, rheaders = await _login(app, "reader")
    admin_cookies, admin_headers = await _login(app, "admin")
    async with _client(app) as ac:
        aid = (await _create_actor(ac, acookies, aheaders, "Archive Me")).json()["id"]

        denied = await ac.post(
            f"/api/v1/actors/{aid}/archive", cookies=rcookies, headers=rheaders
        )
        assert denied.status_code == 403

        done = await ac.post(
            f"/api/v1/actors/{aid}/archive", cookies=admin_cookies, headers=admin_headers
        )
        assert done.status_code == 200 and done.json()["is_active"] is False

        listed = await ac.get("/api/v1/actors?q=Archive Me", cookies=acookies)
        assert aid not in [i["id"] for i in listed.json()["items"]]

        incl = await ac.get(
            "/api/v1/actors?q=Archive Me&include_archived=true", cookies=acookies
        )
        assert aid in [i["id"] for i in incl.json()["items"]]

        back = await ac.post(
            f"/api/v1/actors/{aid}/restore", cookies=admin_cookies, headers=admin_headers
        )
    assert back.status_code == 200 and back.json()["is_active"] is True


# --------------------------------------------------------------------------- search + pagination


async def test_search_matches_name_and_alias(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        aid = (await _create_actor(ac, cookies, headers, "Lurking Hydra")).json()["id"]
        await ac.post(
            f"/api/v1/actors/{aid}/aliases",
            json={"alias": "CozyDuke", "source_name": "Unit 42 writeup"},
            cookies=cookies, headers=headers,
        )
        by_alias = await ac.get("/api/v1/actors?q=cozyd", cookies=cookies)
    ids = [i["id"] for i in by_alias.json()["items"]]
    assert aid in ids  # trgm search reaches aliases


async def test_pagination_cursor_walk(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        for n in ("Pag One", "Pag Two", "Pag Three"):
            r = await _create_actor(ac, cookies, headers, n)
            assert r.status_code == 201
        page1 = await ac.get("/api/v1/actors?q=Pag&limit=1", cookies=cookies)
        body1 = page1.json()
        assert len(body1["items"]) == 1 and body1["next_cursor"] is not None
        page2 = await ac.get(
            f"/api/v1/actors?q=Pag&limit=1&cursor={body1['next_cursor']}", cookies=cookies
        )
        body2 = page2.json()
    assert len(body2["items"]) == 1
    assert body2["items"][0]["id"] != body1["items"][0]["id"]


# --------------------------------------------------------------------------- audit trail


async def test_mutations_and_denials_are_audited(app, actors_db: str) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    rcookies, rheaders = await _login(app, "reader")
    async with _client(app) as ac:
        created = await _create_actor(ac, cookies, headers, "Audited Actor")
        assert created.status_code == 201
        denied = await _create_actor(ac, rcookies, rheaders, "Denied Audit Actor")
        assert denied.status_code == 403

    actions = {r["action"] for r in _sql(
        actors_db,
        "SELECT action FROM audit_log WHERE action IN ('actor.created', 'authz.denied')",
    )}
    assert {"actor.created", "authz.denied"} <= actions


async def test_unknown_actor_detail_is_404(app) -> None:  # type: ignore[no-untyped-def]
    import uuid

    cookies, _ = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{uuid.uuid4()}", cookies=cookies)
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "not_found"
