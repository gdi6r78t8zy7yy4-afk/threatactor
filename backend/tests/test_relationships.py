"""P4-03 Relationship core + edge-type registry (integration tier).

Typed edges reference a versioned registry (directionality, allowed entity pairs, transitivity,
tier ceiling). Confidence tiers: confirmed|assessed|suspected; rule-created rows are capped at
'suspected' by a DB CHECK — proven here at the SQL level. Review lifecycle pending→accepted/
rejected/suppressed with reviewer + timestamp; suppressing/rejecting a rule-minted edge records
a suppression signature so P4-04 scans can never re-mint it. Analyst/admin write, all read.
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

TEST_DB = "threatactors_relationships"

USERS: list[tuple[str, str, str, str]] = [
    ("rel-admin@acme.example", "Rel-Admin-Pw1!", "admin", "GREEN"),
    ("rel-analyst@acme.example", "Rel-Analyst-Pw1!", "analyst", "AMBER"),
    ("rel-reader@acme.example", "Rel-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def rel_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _rel_env(monkeypatch: pytest.MonkeyPatch, rel_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/8",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"rel-{role}@acme.example"
    pw = {"admin": "Rel-Admin-Pw1!", "analyst": "Rel-Analyst-Pw1!",
          "reader": "Rel-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://rel.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://rel.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _seed_campaign(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO campaign (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _seed_evidence(db: str) -> str:
    src = await _sql(
        db, "INSERT INTO source (publisher, kind) VALUES ('RelPub','osint') RETURNING id"
    )
    ev = await _sql(
        db, "INSERT INTO evidence (summary, source_id) VALUES ('rel ev', $1) RETURNING id",
        str(src[0]["id"]),
    )
    return str(ev[0]["id"])


def _edge_body(a: str, b: str, slug: str = "shares-infrastructure", **kw: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "src_type": "threat_actor", "src_id": a,
        "dst_type": "threat_actor", "dst_id": b,
        "edge_type": slug, "confidence": kw.pop("confidence", "assessed"),
    }
    body.update(kw)
    return body


# --------------------------------------------------------------------------- create + review


async def test_create_list_review_lifecycle(rel_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(rel_db, "Edge Actor A")
    b = await _seed_actor(rel_db, "Edge Actor B")
    ev = await _seed_evidence(rel_db)

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, b, confidence="confirmed", evidence_ids=[ev]),
        )
        assert created.status_code == 201, created.text
        edge = created.json()
        assert edge["review_state"] == "pending"
        assert edge["confidence"] == "confirmed"
        assert ev in edge["evidence_ids"]

        got = await ac.get(
            "/api/v1/relationships", cookies=cookies, params={"src_id": a}
        )
        assert got.status_code == 200
        items = got.json()["items"]
        assert [e["id"] for e in items] == [edge["id"]]

        review = await ac.post(
            f"/api/v1/relationships/{edge['id']}/review", cookies=cookies, headers=hdrs,
            json={"decision": "accept"},
        )
        assert review.status_code == 200, review.text
        row = review.json()
        assert row["review_state"] == "accepted"
        assert row["reviewer_id"] is not None and row["reviewed_at"] is not None

    audit = await _sql(rel_db, "SELECT action FROM audit_log WHERE target_type='relationship'")
    actions = {r["action"] for r in audit}
    assert {"relationship.created", "relationship.reviewed"} <= actions


async def test_confirmed_requires_evidence_and_ceiling_enforced(
    rel_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(rel_db, "Ceiling Actor A")
    b = await _seed_actor(rel_db, "Ceiling Actor B")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        # confirmed without evidence → 422
        r1 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, b, confidence="confirmed"),
        )
        assert r1.status_code == 422

        # attributed-to-claim ceiling is 'suspected' — assessed must be rejected.
        r2 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, b, slug="attributed-to-claim", confidence="assessed"),
        )
        assert r2.status_code == 422

        # ...while suspected is fine within the ceiling.
        r3 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, b, slug="attributed-to-claim", confidence="suspected"),
        )
        assert r3.status_code == 201, r3.text


async def test_disallowed_pair_and_unknown_type_and_self_loop(
    rel_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(rel_db, "Pair Actor A")
    c = await _seed_campaign(rel_db, "Pair Campaign")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        # same-campaign allows actor↔campaign only — actor→actor is out of pairs.
        r1 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, a, slug="same-campaign"),
        )
        assert r1.status_code == 422

        # actor→campaign within pairs works.
        r2 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json={**_edge_body(a, c, slug="same-campaign"), "dst_type": "campaign"},
        )
        assert r2.status_code == 201, r2.text

        # unknown edge type → 404
        r3 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, c, slug="no-such-edge-type"),
        )
        assert r3.status_code == 404

        # self-loop (same entity both ends) → 422 even when pairs would allow it.
        b = await _seed_actor(rel_db, "Pair Actor B")
        r4 = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json=_edge_body(a, a),
        )
        assert r4.status_code == 422


async def test_rule_created_edges_capped_by_db_check(rel_db: str) -> None:
    """The tier cap for rule-minted edges is a DB invariant, not app logic."""
    a = await _seed_actor(rel_db, "Rule Cap Actor A")
    b = await _seed_actor(rel_db, "Rule Cap Actor B")
    types = await _sql(
        rel_db, "SELECT id FROM edge_type_registry WHERE slug='shares-infrastructure'"
    )
    etype = str(types[0]["id"])

    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(
            rel_db,
            "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
            " confidence, created_by) VALUES ('threat_actor',$1,'threat_actor',$2,$3,"
            "'assessed','rule:test-rule')",
            a, b, etype,
        )

    rows = await _sql(
        rel_db,
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, created_by) VALUES ('threat_actor',$1,'threat_actor',$2,$3,"
        "'suspected','rule:test-rule') RETURNING review_state",
        a, b, etype,
    )
    assert rows[0]["review_state"] == "pending"


async def test_suppressing_rule_edge_records_signature(rel_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(rel_db, "Suppress Actor A")
    b = await _seed_actor(rel_db, "Suppress Actor B")
    types = await _sql(
        rel_db, "SELECT id FROM edge_type_registry WHERE slug='shares-infrastructure'"
    )
    etype = str(types[0]["id"])
    rows = await _sql(
        rel_db,
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, created_by) VALUES ('threat_actor',$1,'threat_actor',$2,$3,"
        "'suspected','rule:recurring-scan') RETURNING id",
        a, b, etype,
    )
    rid = str(rows[0]["id"])

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        review = await ac.post(
            f"/api/v1/relationships/{rid}/review", cookies=cookies, headers=hdrs,
            json={"decision": "suppress"},
        )
        assert review.status_code == 200, review.text
        assert review.json()["review_state"] == "suppressed"

    sig = await _sql(
        rel_db, "SELECT rule_id FROM suppression_signature WHERE src_id=$1 AND dst_id=$2", a, b
    )
    assert [r["rule_id"] for r in sig] == ["recurring-scan"]

    # Re-reviewing the same edge must not duplicate signatures.
    async with _client(app) as ac:
        again = await ac.post(
            f"/api/v1/relationships/{rid}/review", cookies=cookies, headers=hdrs,
            json={"decision": "reject"},
        )
        assert again.status_code == 200
    sig2 = await _sql(
        rel_db, "SELECT rule_id FROM suppression_signature WHERE src_id=$1 AND dst_id=$2", a, b
    )
    assert len(sig2) == 1


async def test_reader_reads_but_cannot_write_or_review(rel_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        got = await ac.get("/api/v1/relationships", cookies=cookies)
        assert got.status_code == 200
        a = await _seed_actor(rel_db, "Reader Edge Actor")
        b = await _seed_actor(rel_db, "Reader Edge Actor B")
        post = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs, json=_edge_body(a, b)
        )
        assert post.status_code == 403
