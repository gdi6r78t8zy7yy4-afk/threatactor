"""P4-04 Correlation rules → pending edges (integration tier).

The scan is deterministic, idempotent and capped: every minted edge carries created_by='rule:<id>',
confidence 'suspected', review_state 'pending' and JSONB rule evidence (rule id + inputs) so the
review queue can explain *why* a link exists (rule 6). Suppressed/rejected pairs are never
re-minted; repeat scans create zero duplicates. Rules NEVER auto-accept anything.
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

TEST_DB = "threatactors_correlation"

USERS: list[tuple[str, str, str, str]] = [
    ("corr-admin@acme.example", "Corr-Admin-Pw1!", "admin", "GREEN"),
    ("corr-analyst@acme.example", "Corr-Analyst-Pw1!", "analyst", "AMBER"),
    ("corr-reader@acme.example", "Corr-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def corr_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _corr_env(monkeypatch: pytest.MonkeyPatch, corr_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/7",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"corr-{role}@acme.example"
    pw = {"admin": "Corr-Admin-Pw1!", "analyst": "Corr-Analyst-Pw1!",
          "reader": "Corr-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://corr.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://corr.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


def _jsonb(value: Any) -> dict[str, Any]:  # noqa: ANN401 — asyncpg hands JSONB back as text
    import json

    return json.loads(value) if isinstance(value, str) else value


async def _seed_campaign_with_actors(
    db: str, camp_name: str, actor_names: list[str]
) -> dict[str, Any]:
    camp = await _sql(db, "INSERT INTO campaign (name) VALUES ($1) RETURNING id", camp_name)
    cid = str(camp[0]["id"])
    aids: list[str] = []
    for name in actor_names:
        rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
        aid = str(rows[0]["id"])
        aids.append(aid)
        await _sql(
            db, "INSERT INTO actor_campaign (campaign_id, actor_id) VALUES ($1,$2)", cid, aid
        )
    return {"campaign_id": cid, "actor_ids": aids}


async def _rule_edges(db: str, campaign_id: str) -> list[asyncpg.Record]:
    return await _sql(
        db,
        "SELECT id, confidence, review_state, created_by, rule_evidence"
        " FROM relationship WHERE dst_type='campaign' AND dst_id=$1 AND created_by LIKE 'rule:%'",
        campaign_id,
    )


async def test_scan_mints_pending_capped_edges_with_rule_evidence(
    corr_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    seeded = await _seed_campaign_with_actors(
        corr_db, "Corr Camp One", ["Corr Actor X", "Corr Actor Y"]
    )
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        scan1 = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert scan1.status_code == 200, scan1.text
        body = scan1.json()
        assert body["created"] >= 2
        assert "same-campaign" in [r["id"] for r in body["rules"]]

        # Idempotent: a second scan creates nothing new.
        scan2 = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert scan2.status_code == 200
        again = scan2.json()
        assert again["created"] == 0

    edges = await _rule_edges(corr_db, seeded["campaign_id"])
    assert len(edges) == 2
    for e in edges:
        # Capped + pending — rules never auto-accept (rules 1/6).
        assert e["confidence"] == "suspected"
        assert e["review_state"] == "pending"
        assert e["created_by"] == "rule:same-campaign"
        ev = _jsonb(e["rule_evidence"])
        assert ev["rule_id"] == "same-campaign" and "inputs" in ev

    audit = await _sql(corr_db, "SELECT action FROM audit_log WHERE action='correlation.scan'")
    assert len(audit) >= 2


async def test_suppressed_pair_never_reminted_across_scans(
    corr_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    seeded = await _seed_campaign_with_actors(
        corr_db, "Corr Camp Two", ["Corr Actor Z"]
    )
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        r1 = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert r1.status_code == 200

        edges = await _rule_edges(corr_db, seeded["campaign_id"])
        assert len(edges) == 1
        rid = str(edges[0]["id"])

        sup = await ac.post(
            f"/api/v1/relationships/{rid}/review", cookies=cookies, headers=hdrs,
            json={"decision": "suppress"},
        )
        assert sup.status_code == 200, sup.text

        # Two more scans after suppression — the pair must never come back.
        for _ in range(2):
            r = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
            assert r.status_code == 200 and r.json()["created"] >= 0

    edges_after = await _rule_edges(corr_db, seeded["campaign_id"])
    assert len(edges_after) == 1  # still exactly the one suppressed row


async def test_rejected_rule_edge_not_reminted(corr_db: str, app) -> None:  # type: ignore[no-untyped-def]
    seeded = await _seed_campaign_with_actors(
        corr_db, "Corr Camp Three", ["Corr Actor W"]
    )
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        r1 = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert r1.status_code == 200

        edges = await _rule_edges(corr_db, seeded["campaign_id"])
        rid = str(edges[0]["id"])
        rej = await ac.post(
            f"/api/v1/relationships/{rid}/review", cookies=cookies, headers=hdrs,
            json={"decision": "reject"},
        )
        assert rej.status_code == 200

        r2 = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert r2.status_code == 200

    edges_after = await _rule_edges(corr_db, seeded["campaign_id"])
    assert len(edges_after) == 1


async def test_pending_queue_surfaces_rule_evidence_via_api(
    corr_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    seeded = await _seed_campaign_with_actors(
        corr_db, "Corr Camp Four", ["Corr Actor V"]
    )
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)

        got = await ac.get(
            "/api/v1/relationships",
            cookies=cookies,
            params={"review_state": "pending", "created_by_prefix": "rule:"},
        )
        assert got.status_code == 200
        mine = [
            r for r in got.json()["items"]
            if r["dst_id"] == seeded["campaign_id"]
        ]
        assert len(mine) == 1
        ev = mine[0]["rule_evidence"]
        assert ev["rule_id"] == "same-campaign"
        # Evidence exposes the inputs so analysts can inspect WHY the link exists (rule 6).
        assert ev["inputs"]["campaign_name"] == "Corr Camp Four"


async def test_reader_cannot_scan(corr_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        scan = await ac.post("/api/v1/correlation-rules/scan", cookies=cookies, headers=hdrs)
        assert scan.status_code == 403
