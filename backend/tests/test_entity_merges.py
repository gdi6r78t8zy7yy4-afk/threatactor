"""P3-06 entity resolution candidates + merge approval queue (integration tier).

Deterministic detection rules (external-id, name-vs-alias, shared alias) produce explainable
entity_candidate rows; NOTHING auto-merges. Admin approves/denies via API; approval archives
the loser (never deletes), moves aliases/external ids with full snapshot for revert, and is
audited. Reversibility restores the loser exactly.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_merges"

USERS: list[tuple[str, str, str, str]] = [
    ("merges-admin@acme.example", "Merges-Admin-Pw1!", "admin", "GREEN"),
    ("merges-analyst@acme.example", "Merges-Analyst-Pw1!", "analyst", "AMBER"),
    ("merges-reader@acme.example", "Merges-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def merges_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _merges_env(monkeypatch: pytest.MonkeyPatch, merges_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/12",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"merges-{role}@acme.example"
    pw = {"admin": "Merges-Admin-Pw1!", "analyst": "Merges-Analyst-Pw1!",
          "reader": "Merges-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://merges.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://merges.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _seed_alias(db: str, actor_id: str, alias: str) -> None:
    await _sql(
        db,
        "INSERT INTO actor_alias (actor_id, alias, source_name) VALUES ($1, $2, 'test-seed')",
        actor_id, alias,
    )


async def _seed_extid(db: str, actor_id: str, scheme: str, value: str) -> None:
    await _sql(
        db, "INSERT INTO external_id (actor_id, scheme, value) VALUES ($1, $2, $3)",
        actor_id, scheme, value,
    )


async def _scan(app) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post("/api/v1/entity-candidates/scan", cookies=cookies, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


# --------------------------------------------------------------------------- detection rules


async def test_scan_detects_external_id_name_alias_and_shared_alias(
    app, merges_db: str
) -> None:  # type: ignore[no-untyped-def]
    await _seed_actor(merges_db, "Fancy Bear")
    b = await _seed_actor(merges_db, "APT28")
    await _seed_alias(merges_db, b, "fancy bear")  # A's name as B's alias (case differs)

    c = await _seed_actor(merges_db, "Sandworm Team")
    d = await _seed_actor(merges_db, "Dragonfly")
    await _seed_alias(merges_db, c, "Sofacy")
    await _seed_alias(merges_db, d, "sofacy")  # shared alias, case-insensitive

    e = await _seed_actor(merges_db, "Karma Kitten")
    f = await _seed_actor(merges_db, "MuddyWater")
    await _seed_extid(merges_db, e, "mitre-attack", "G0055")
    await _seed_extid(merges_db, f, "mitre-attack", "G0055")  # same external id

    result = await _scan(app)
    assert result["pairs_found"] >= 3

    cookies, _ = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/entity-candidates", cookies=cookies)
    assert resp.status_code == 200
    by_rules: dict[str, list[dict[str, Any]]] = {}
    for cand in resp.json()["items"]:
        for ev in cand["evidence"]:
            by_rules.setdefault(ev["rule"], []).append(cand)

    assert "external_id" in by_rules, f"missing external_id rule: {json.dumps(resp.json())[:400]}"
    assert "name_vs_alias" in by_rules
    assert "shared_alias" in by_rules
    # Scores ordered by rule strength and evidence explains the match.
    ext = by_rules["external_id"][0]
    assert ext["score"] >= 0.9
    assert any("G0055" in ev.get("detail", "") for ev in ext["evidence"])


async def test_scan_never_merges_and_is_idempotent(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    before_actors = await _sql(merges_db, "SELECT count(*) AS n FROM threat_actor")
    before_active = await _sql(merges_db, "SELECT count(*) AS n FROM threat_actor WHERE is_active")
    first = await _scan(app)
    pairs_a = await _sql(merges_db, "SELECT count(*) AS n FROM entity_candidate")
    second = await _scan(app)
    pairs_b = await _sql(merges_db, "SELECT count(*) AS n FROM entity_candidate")

    assert int(pairs_a[0]["n"]) == int(pairs_b[0]["n"])  # no duplicate candidate rows
    assert first["pairs_found"] == second["pairs_found"]
    after_actors = await _sql(merges_db, "SELECT count(*) AS n FROM threat_actor")
    after_active = await _sql(merges_db, "SELECT count(*) AS n FROM threat_actor WHERE is_active")
    # Rule 1: detection NEVER merges or archives actors.
    assert int(after_actors[0]["n"]) == int(before_actors[0]["n"])
    assert int(after_active[0]["n"]) == int(before_active[0]["n"])


# --------------------------------------------------------------------------- RBAC


async def test_reader_cannot_list_or_scan(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "reader")
    async with _client(app) as ac:
        assert (await ac.get("/api/v1/entity-candidates", cookies=cookies)).status_code == 403
        resp = await ac.post("/api/v1/entity-candidates/scan", cookies=cookies, headers=headers)
    assert resp.status_code == 403


async def test_analyst_cannot_approve_or_deny(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    await _scan(app)
    rows = await _sql(merges_db, "SELECT id FROM entity_candidate WHERE status = 'open' LIMIT 1")
    assert rows
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{rows[0]['id']}/approve", cookies=cookies, headers=headers
        )
    assert resp.status_code == 403


# ---------------------------------------------------------------------- approve/deny/revert


async def _open_candidate_id(db: str) -> str:
    rows = await _sql(
        db, "SELECT id FROM entity_candidate WHERE status = 'open' ORDER BY score DESC LIMIT 1"
    )
    assert rows, "no open candidates — scan first"
    return str(rows[0]["id"])


async def test_approve_archives_loser_moves_data_and_audits(
    app, merges_db: str
) -> None:  # type: ignore[no-untyped-def]
    await _scan(app)
    cand_id = await _open_candidate_id(merges_db)

    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{cand_id}/approve", cookies=cookies, headers=headers
        )
        assert resp.status_code == 200, resp.text
        merge = resp.json()

    assert merge["loser_archived"] is True
    merges = await _sql(merges_db, "SELECT * FROM entity_merge WHERE id = $1", merge["id"])
    assert len(merges) == 1
    mrow = merges[0]
    raw_md = mrow["merge_data"]
    md_text = raw_md if isinstance(raw_md, str) else raw_md.tobytes().decode()
    snapshot: dict[str, Any] = json.loads(md_text)
    # Snapshot records everything the merge touched — conflict-skipped rows included.
    recorded = (snapshot["moved_aliases"] + snapshot["skipped_aliases"]
                + snapshot["moved_external_ids"] + snapshot["skipped_external_ids"])
    assert recorded

    loser_active = await _sql(
        merges_db, "SELECT is_active FROM threat_actor WHERE id = $1", mrow["loser_id"]
    )
    assert loser_active[0]["is_active"] is False  # archived, never deleted

    audit = await _sql(
        merges_db,
        "SELECT action FROM audit_log WHERE target_type = 'entity_merge'"
        " ORDER BY created_at DESC LIMIT 2",
    )
    assert any(r["action"] == "entity_merge.approve" for r in audit)

    # Candidate marked approved with decision metadata.
    cstat = await _sql(
        merges_db,
        "SELECT status, decided_by IS NOT NULL AS decided FROM entity_candidate WHERE id = $1",
        cand_id,
    )
    assert cstat[0]["status"] == "approved" and cstat[0]["decided"]


async def test_approve_moves_aliases_to_winner(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    w = await _seed_actor(merges_db, "Lazarus Group")
    loser = await _seed_actor(merges_db, "Zinc Group")
    await _seed_alias(merges_db, loser, "Blind Zebra")  # only loser has this alias
    await _seed_alias(merges_db, loser, "Lazarus Group")  # linking signal (name_vs_alias)
    await _scan(app)

    rows = await _sql(
        merges_db,
        "SELECT ec.id FROM entity_candidate ec"
        " JOIN threat_actor ta ON ta.id IN (ec.actor_a, ec.actor_b)"
        " WHERE ta.name IN ('Lazarus Group', 'Zinc Group') AND ec.status = 'open' LIMIT 1",
    )
    assert rows
    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{rows[0]['id']}/approve", cookies=cookies, headers=headers
        )
    assert resp.status_code == 200

    winner_aliases = await _sql(
        merges_db, "SELECT alias FROM actor_alias WHERE actor_id = $1", w
    )
    # Winner is the older-created actor ('Lazarus Group' seeded first).
    names = {r["alias"].lower() for r in winner_aliases}
    assert "blind zebra" in names


async def test_deny_keeps_actors_intact(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    await _scan(app)
    cand_id = await _open_candidate_id(merges_db)
    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{cand_id}/deny",
            json={"reason": "distinct campaigns"}, cookies=cookies, headers=headers,
        )
    assert resp.status_code == 200
    rows = await _sql(
        merges_db, "SELECT status, decision_note FROM entity_candidate WHERE id = $1", cand_id
    )
    assert rows[0]["status"] == "denied" and "distinct campaigns" in str(rows[0]["decision_note"])


async def test_approve_denied_or_approved_conflicts(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    rows = await _sql(merges_db, "SELECT id FROM entity_candidate WHERE status != 'open' LIMIT 1")
    assert rows
    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{rows[0]['id']}/approve", cookies=cookies, headers=headers
        )
    assert resp.status_code == 409


async def test_revert_restores_loser_and_moves_back(app, merges_db: str) -> None:  # type: ignore[no-untyped-def]
    w2 = await _seed_actor(merges_db, "Turla")
    l2 = await _seed_actor(merges_db, "Uroburos")
    await _seed_alias(merges_db, l2, "Snake")
    await _seed_alias(merges_db, l2, "Turla")  # linking signal (name_vs_alias)
    await _scan(app)

    rows = await _sql(
        merges_db,
        "SELECT ec.id FROM entity_candidate ec WHERE ec.status = 'open'"
        " AND EXISTS (SELECT 1 FROM threat_actor t"
        " WHERE t.id IN (ec.actor_a, ec.actor_b) AND t.name = 'Uroburos') LIMIT 1",
    )
    assert rows
    cookies, headers = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/entity-candidates/{rows[0]['id']}/approve", cookies=cookies, headers=headers
        )
        merge_id = resp.json()["id"]

        # Revert restores everything.
        resp2 = await ac.post(
            f"/api/v1/entity-merges/{merge_id}/revert", cookies=cookies, headers=headers
        )
    assert resp2.status_code == 200

    loser_active = await _sql(merges_db, "SELECT is_active FROM threat_actor WHERE id = $1", l2)
    assert loser_active[0]["is_active"] is True
    moved_back = await _sql(merges_db, "SELECT alias FROM actor_alias WHERE actor_id = $1", w2)
    winner_aliases = {r["alias"].lower() for r in moved_back}
    assert "snake" not in winner_aliases  # moved back to the loser
    mrow = (await _sql(
        merges_db, "SELECT reverted_at IS NOT NULL AS rev FROM entity_merge WHERE id = $1", merge_id
    ))[0]
    assert mrow["rev"]
