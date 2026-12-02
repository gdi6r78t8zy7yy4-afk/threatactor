"""P4-05 Diamond Model instances + Kill Chain observations (integration tier).

Diamond instances are per-thread snapshots linked by previous_instance_id (phase transitions)
with meta-characteristics and many role links per diamond corner. Kill Chain observations record
what was seen (or deliberately not seen / unassessable) per subject and stage — 'absent' with an
observability note is a first-class, honest outcome, never silently omitted. Analyst/admin write,
all roles read; writes audited.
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

TEST_DB = "threatactors_diamond"

USERS: list[tuple[str, str, str, str]] = [
    ("dia-admin@acme.example", "Dia-Admin-Pw1!", "admin", "GREEN"),
    ("dia-analyst@acme.example", "Dia-Analyst-Pw1!", "analyst", "AMBER"),
    ("dia-reader@acme.example", "Dia-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def dia_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _dia_env(monkeypatch: pytest.MonkeyPatch, dia_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/6",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"dia-{role}@acme.example"
    pw = {"admin": "Dia-Admin-Pw1!", "analyst": "Dia-Analyst-Pw1!",
          "reader": "Dia-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://dia.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://dia.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


def _diamond_body(actor_id: str, **kw: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "confidence": "assessed",
        "complexity": 3,
        "multi_stage": True,
        "extension": "victimology skews finance",
        "roles": [
            {"role": "adversary", "entity_type": "threat_actor", "entity_id": actor_id},
            {"role": "capability", "entity_type": "threat_actor", "entity_id": actor_id},
        ],
    }
    body.update(kw)
    return body


# --------------------------------------------------------------------------- diamond


async def test_diamond_instance_lifecycle_and_thread_chain(dia_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(dia_db, "Diamond Actor")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        first = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs, json=_diamond_body(a)
        )
        assert first.status_code == 201, first.text
        inst = first.json()
        assert inst["confidence"] == "assessed"
        assert inst["complexity"] == 3 and inst["multi_stage"] is True
        thread_id = inst["thread_id"]
        assert len(inst["roles"]) == 2
        assert {r["role"] for r in inst["roles"]} == {"adversary", "capability"}

        # Phase transition: second instance chained to the first, same thread.
        second = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs,
            json={**_diamond_body(a), "previous_instance_id": inst["id"]},
        )
        assert second.status_code == 201, second.text
        chain = second.json()
        assert chain["thread_id"] == thread_id
        assert chain["previous_instance_id"] == inst["id"]

        # Query by thread returns the whole chain, oldest first.
        got = await ac.get(
            "/api/v1/diamond-instances", cookies=cookies, params={"thread_id": thread_id}
        )
        assert got.status_code == 200
        items = got.json()["items"]
        assert [i["id"] for i in items] == [inst["id"], chain["id"]]

    audit = await _sql(dia_db, "SELECT action FROM audit_log WHERE target_type='diamond_instance'")
    assert len(audit) >= 2


async def test_diamond_validation_branches(dia_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(dia_db, "Diamond Actor B")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        # No role links → 422 (a diamond with no corners is not an observation).
        r1 = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs,
            json=_diamond_body(a, roles=[]),
        )
        assert r1.status_code == 422

        # Unknown endpoint entity → 404.
        r2 = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs,
            json=_diamond_body(a, roles=[
                {"role": "victim", "entity_type": "threat_actor",
                 "entity_id": "00000000-0000-0000-0000-000000000099"},
            ]),
        )
        assert r2.status_code == 404

        # Unknown previous instance → 404.
        r3 = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs,
            json=_diamond_body(a, previous_instance_id="00000000-0000-0000-0000-000000000098"),
        )
        assert r3.status_code == 404

        # Chaining across threads is a data-integrity violation → 422.
        base = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs, json=_diamond_body(a)
        )
        assert base.status_code == 201
        r4 = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs,
            json={**_diamond_body(a), "previous_instance_id": base.json()["id"],
                  "thread_id": "00000000-0000-0000-0000-000000000097"},
        )
        assert r4.status_code == 422


# --------------------------------------------------------------------------- kill chain


async def test_killchain_observation_states_and_query(dia_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(dia_db, "Killchain Actor")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        seen = await ac.post(
            "/api/v1/killchain-observations", cookies=cookies, headers=hdrs,
            json={
                "subject_type": "threat_actor", "subject_id": a,
                "stage": "delivery", "observation_state": "observed",
                "first_seen": "2026-11-01T00:00:00Z", "last_seen": "2026-11-20T00:00:00Z",
                "uncertainty": "date range from single report",
            },
        )
        assert seen.status_code == 201, seen.text
        row = seen.json()
        assert row["stage"] == "delivery" and row["observation_state"] == "observed"

        # 'absent' with an observability note is a first-class honest outcome.
        absent = await ac.post(
            "/api/v1/killchain-observations", cookies=cookies, headers=hdrs,
            json={
                "subject_type": "threat_actor", "subject_id": a,
                "stage": "installation", "observation_state": "absent",
                "observability_note": "no endpoint telemetry in collection window",
            },
        )
        assert absent.status_code == 201, absent.text

        # first_seen after last_seen → 422.
        r_bad = await ac.post(
            "/api/v1/killchain-observations", cookies=cookies, headers=hdrs,
            json={
                "subject_type": "threat_actor", "subject_id": a,
                "stage": "reconnaissance", "observation_state": "observed",
                "first_seen": "2026-11-25T00:00:00Z", "last_seen": "2026-11-01T00:00:00Z",
            },
        )
        assert r_bad.status_code == 422

        # Unknown subject → 404.
        r_404 = await ac.post(
            "/api/v1/killchain-observations", cookies=cookies, headers=hdrs,
            json={
                "subject_type": "threat_actor",
                "subject_id": "00000000-0000-0000-0000-000000000096",
                "stage": "delivery", "observation_state": "observed",
            },
        )
        assert r_404.status_code == 404

        # Query by subject; stage filter narrows.
        got = await ac.get(
            "/api/v1/killchain-observations", cookies=cookies, params={"subject_id": a}
        )
        assert got.status_code == 200
        assert len(got.json()["items"]) == 2

        one = await ac.get(
            "/api/v1/killchain-observations", cookies=cookies,
            params={"subject_id": a, "stage": "installation"},
        )
        items = one.json()["items"]
        assert [i["stage"] for i in items] == ["installation"]

    audit = await _sql(
        dia_db, "SELECT action FROM audit_log WHERE target_type='killchain_observation'"
    )
    assert len(audit) >= 2


async def test_reader_reads_but_cannot_write(dia_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(dia_db, "Diamond Reader Actor")
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        got = await ac.get("/api/v1/diamond-instances", cookies=cookies)
        assert got.status_code == 200
        post = await ac.post(
            "/api/v1/diamond-instances", cookies=cookies, headers=hdrs, json=_diamond_body(a)
        )
        assert post.status_code == 403
        obs = await ac.get("/api/v1/killchain-observations", cookies=cookies)
        assert obs.status_code == 200
