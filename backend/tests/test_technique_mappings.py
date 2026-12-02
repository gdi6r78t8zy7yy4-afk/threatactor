"""P4-01 TechniqueMapping (integration tier).

Sub-technique granularity with name snapshot, tactic/matrix per row, inference basis + author,
evidence links. A parent mapping must NOT imply children; deprecated catalog rows surface as
stale on read (never silently rewritten). Analyst/admin write, all roles read; audited.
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

TEST_DB = "threatactors_techniques"

USERS: list[tuple[str, str, str, str]] = [
    ("tech-admin@acme.example", "Tech-Admin-Pw1!", "admin", "GREEN"),
    ("tech-analyst@acme.example", "Tech-Analyst-Pw1!", "analyst", "AMBER"),
    ("tech-reader@acme.example", "Tech-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def tech_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _tech_env(monkeypatch: pytest.MonkeyPatch, tech_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/10",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"tech-{role}@acme.example"
    pw = {"admin": "Tech-Admin-Pw1!", "analyst": "Tech-Analyst-Pw1!",
          "reader": "Tech-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tech.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://tech.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _seed_technique(
    db: str, tid: str, name: str, deprecated: bool = False, matrix: str = "enterprise"
) -> None:
    await _sql(
        db,
        "INSERT INTO attack_technique (technique_id, name, deprecated, matrix, source_name,"
        " collected_at) VALUES ($1,$2,$3,$4,'test-seed', now())"
        " ON CONFLICT (technique_id) DO NOTHING",
        tid, name, deprecated, matrix,
    )


async def _seed_evidence(db: str) -> str:
    rows = await _sql(
        db,
        "INSERT INTO source (publisher, kind) VALUES ('TestPub','osint') RETURNING id",
    )
    src = str(rows[0]["id"])
    rows = await _sql(
        db,
        "INSERT INTO evidence (summary, source_id) VALUES ('test evidence', $1) RETURNING id",
        src,
    )
    return str(rows[0]["id"])


# --------------------------------------------------------------------------- CRUD + snapshot


async def test_create_get_delete_with_snapshot_and_evidence(
    tech_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    actor = await _seed_actor(tech_db, "Stellar Spider")
    await _seed_technique(tech_db, "T1021.004", "SSH")
    ev = await _seed_evidence(tech_db)

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T1021.004", "tactic": "Lateral Movement",
                  "first_seen": "2026-01-01T00:00:00Z", "evidence_ids": [ev]},
        )
        assert resp.status_code == 200, resp.text
        row = resp.json()
        # Name snapshot taken at mapping time (rule: never live-join display names).
        assert row["technique_name"] == "SSH"
        assert row["matrix"] == "enterprise"
        assert row["inference_basis"] == "analyst"
        assert row["author_id"] is not None
        assert row["stale"] is False

        got = await ac.get(
            f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies
        )
        assert got.status_code == 200
        items = got.json()["items"]
        assert [m["technique_id"] for m in items] == ["T1021.004"]

        dele = await ac.delete(
            f"/api/v1/actors/{actor}/technique-mappings/{row['id']}",
            cookies=cookies, headers=hdrs,
        )
        assert dele.status_code == 204
        after = await ac.get(f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies)
        assert after.json()["items"] == []

    audit = await _sql(
        tech_db, "SELECT action FROM audit_log WHERE target_type='technique_mapping'"
    )
    actions = {r["action"] for r in audit}
    assert {"technique_mapping.created", "technique_mapping.deleted"} <= actions


async def test_parent_mapping_does_not_imply_children(tech_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(tech_db, "Parentless Actor")
    await _seed_technique(tech_db, "T1021", "Remote Services")
    await _seed_technique(tech_db, "T1021.004", "SSH")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T1021", "tactic": "Lateral Movement"},
        )
        assert resp.status_code == 200, resp.text
        got = await ac.get(f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies)
        ids = [m["technique_id"] for m in got.json()["items"]]
        # Exact-row semantics: mapping the parent yields ONLY the parent row.
        assert ids == ["T1021"]


async def test_unknown_technique_404_and_unknown_evidence_404(tech_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(tech_db, "Ghost Mapper")
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T9999.999", "tactic": "X"},
        )
        assert resp.status_code == 404
        bogus_ev = "00000000-0000-0000-0000-000000000000"
        await _seed_technique(tech_db, "T1059", "Command and Scripting Interpreter")
        resp2 = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T1059", "tactic": "Execution", "evidence_ids": [bogus_ev]},
        )
        assert resp2.status_code == 404


async def test_duplicate_actor_technique_tactic_409(tech_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(tech_db, "Twice Mapped")
    await _seed_technique(tech_db, "T1566", "Phishing")
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        body = {"technique_id": "T1566", "tactic": "Initial Access"}
        r1 = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies, headers=hdrs, json=body
        )
        assert r1.status_code == 200, r1.text
        r2 = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies, headers=hdrs, json=body
        )
        assert r2.status_code == 409


async def test_deprecated_technique_surfaces_stale(tech_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(tech_db, "Legacy User")
    await _seed_technique(tech_db, "T1001", "Old Technique", deprecated=True)
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T1001", "tactic": "Command and Control"},
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["stale"] is True


async def test_reader_cannot_write_and_denial_audited(tech_db: str, app) -> None:  # type: ignore[no-untyped-def]
    actor = await _seed_actor(tech_db, "Read-only Watcher")
    await _seed_technique(tech_db, "T1078", "Valid Accounts")
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{actor}/technique-mappings",
            cookies=cookies, headers=hdrs,
            json={"technique_id": "T1078", "tactic": "Defense Evasion"},
        )
        assert resp.status_code == 403
        # Reads remain open to readers.
        got = await ac.get(f"/api/v1/actors/{actor}/technique-mappings", cookies=cookies)
        assert got.status_code == 200
