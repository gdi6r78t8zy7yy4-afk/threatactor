"""P5-02 ATT&CK matrix data feed with two-channel encoding (integration tier).

The matrix view must never conflate *how we know* a technique is associated with an actor
(observed vs inferred) with *how confident we are* — those are separate visual channels by
design. This endpoint therefore encodes per-cell provenance: observed = analyst or
source-asserted mappings, inferred = rule-derived mappings; a technique can carry both.

Deprecated techniques stay visible but flagged — silently dropping them would make historical
analysis look like it lost data.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_matrix"

USERS: list[tuple[str, str, str, str]] = [
    ("matrix-admin@acme.example", "Matrix-Admin-Pw1!", "admin", "GREEN"),
    ("matrix-reader@acme.example", "Matrix-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def mtx_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _mtx_env(monkeypatch: pytest.MonkeyPatch, mtx_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(mtx_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/2",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    email = f"matrix-{role}@acme.example"
    pw = {"admin": "Matrix-Admin-Pw1!", "reader": "Matrix-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://mtx.test") as ac:
        resp = await ac.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies


def _client(app):  # type: ignore[no-untyped-def]
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://mtx.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _tech(db: str, tid: str, name: str, deprecated: bool = False) -> None:
    await _sql(
        db,
        "INSERT INTO attack_technique (technique_id, name, matrix, source_name, collected_at,"
        " deprecated) VALUES ($1,$2,'enterprise','mitre-attack', now(), $3)",
        tid, name, deprecated,
    )


async def _mapping(
    db: str, actor: str, tid: str, tactic: str, basis: str, name: str = "snap"
) -> None:
    await _sql(
        db,
        "INSERT INTO technique_mapping (actor_id, technique_id, technique_name, matrix,"
        " tactic, inference_basis) VALUES ($1,$2,$3,'enterprise',$4,$5)",
        actor, tid, name, tactic, basis,
    )


async def test_matrix_two_channel_encoding_and_deprecated_flag(
    mtx_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _actor(mtx_db, "Matrix Actor")
    await _tech(mtx_db, "T1059", "Command and Scripting Interpreter")
    await _tech(mtx_db, "T1486", "Data Encrypted for Impact")
    await _tech(mtx_db, "T9999", "Retired Legacy Tech", deprecated=True)

    # T1059: analyst (observed) + rule-derived (inferred) → both channels on one cell.
    name_1059 = "Command and Scripting Interpreter"
    await _mapping(mtx_db, a, "T1059", "execution", "analyst", name_1059)
    await _mapping(mtx_db, a, "T1059", "execution", "rule-derived", name_1059)
    # T1486: source-asserted only → observed channel.
    name_1486 = "Data Encrypted for Impact"
    await _mapping(mtx_db, a, "T1486", "impact", "source-asserted", name_1486)
    # Deprecated technique stays visible, flagged.
    await _mapping(mtx_db, a, "T9999", "execution", "analyst", "Retired Legacy Tech")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/attack-matrix", cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()

    tactics = {t["tactic"]: t for t in body["tactics"]}
    assert set(tactics) == {"execution", "impact"}

    cells = {c["technique_id"]: c for c in tactics["execution"]["techniques"]}
    assert cells["T1059"]["channels"] == ["inferred", "observed"]  # sorted, both channels
    assert cells["T1059"]["mapping_count"] == 2
    assert cells["T1059"]["deprecated"] is False
    assert cells["T9999"]["deprecated"] is True  # visible but flagged, never dropped

    imp = {c["technique_id"]: c for c in tactics["impact"]["techniques"]}
    assert imp["T1486"]["channels"] == ["observed"]


async def test_matrix_empty_actor_and_404(mtx_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _actor(mtx_db, "Empty Matrix Actor")
    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        r_empty = await ac.get(f"/api/v1/actors/{a}/attack-matrix", cookies=cookies)
        assert r_empty.status_code == 200
        assert r_empty.json()["tactics"] == []

        r_missing = await ac.get(
            f"/api/v1/actors/{uuid4()}/attack-matrix", cookies=cookies
        )
        assert r_missing.status_code == 404
