"""P5-01 Graph endpoint with truncation contract (integration tier).

The graph API is the data feed for the React Flow canvas. Its contract exists so a canvas can
never silently under-render an actor's neighbourhood: every node carries degree_total and a
truncated flag, the response carries a global truncated bool — "showing N of M" must be
computable from the payload alone. Rejected/suppressed edges never appear; pending ones do,
with their review state visible so analysts can act on the canvas.

Determinism is part of correctness here: stable ordering means identical data renders
identically (no edge shuffling between polls).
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

TEST_DB = "threatactors_graph"

USERS: list[tuple[str, str, str, str]] = [
    ("graph-admin@acme.example", "Graph-Admin-Pw1!", "admin", "GREEN"),
    ("graph-analyst@acme.example", "Graph-Analyst-Pw1!", "analyst", "AMBER"),
    ("graph-reader@acme.example", "Graph-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def graph_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _graph_env(monkeypatch: pytest.MonkeyPatch, graph_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(graph_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/3",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    email = f"graph-{role}@acme.example"
    pw = {"admin": "Graph-Admin-Pw1!", "analyst": "Graph-Analyst-Pw1!",
          "reader": "Graph-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://graph.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://graph.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _campaign(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO campaign (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _edge_type(db: str, slug: str) -> str:
    rows = await _sql(db, "SELECT id FROM edge_type_registry WHERE slug=$1", slug)
    return str(rows[0]["id"])


async def _edge(
    db: str, src: tuple[str, str], dst: tuple[str, str], slug: str,
    state: str = "accepted", confidence: str = "assessed",
) -> None:
    await _sql(
        db,
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, review_state, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,'manual')",
        src[0], src[1], dst[0], dst[1], await _edge_type(db, slug), confidence, state,
    )


# --------------------------------------------------------------------------- basics


async def test_graph_depth_and_node_shape(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _actor(graph_db, "Graph Root")
    b = await _actor(graph_db, "Graph Peer B")
    c = await _actor(graph_db, "Graph Peer C")
    d = await _actor(graph_db, "Graph Peer D")
    e = await _actor(graph_db, "Graph Peer E")
    for x, y in ((a, b), (b, c), (c, d), (d, e)):
        await _edge(graph_db, ("threat_actor", x), ("threat_actor", y), "shares-infrastructure")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        r0 = await ac.get(f"/api/v1/actors/{a}/graph?depth=0", cookies=cookies)
        assert r0.status_code == 200, r0.text
        g0 = r0.json()
        assert [n["id"] for n in g0["nodes"]] == [a]
        # depth 0 renders none of the root's neighbours — "showing 0 of M" is truncation.
        assert g0["edges"] == [] and g0["truncated"] is True

        # default depth = 2 → A,B,C only
        rd = await ac.get(f"/api/v1/actors/{a}/graph", cookies=cookies)
        gd = rd.json()
        assert {n["id"] for n in gd["nodes"]} == {a, b, c}

        r4 = await ac.get(f"/api/v1/actors/{a}/graph?depth=4", cookies=cookies)
        g4 = r4.json()
        assert {n["id"] for n in g4["nodes"]} == {a, b, c, d, e}

        # depth beyond max → 422
        r5 = await ac.get(f"/api/v1/actors/{a}/graph?depth=5", cookies=cookies)
        assert r5.status_code == 422

        # node shape: label from domain row, degree bookkeeping present on every node
        nodes = {n["id"]: n for n in g4["nodes"]}
        assert nodes[a]["label"] == "Graph Root" and nodes[a]["type"] == "threat_actor"
        for n in nodes.values():
            assert isinstance(n["degree_total"], int) and n["truncated"] is False

    # unknown actor → 404
    from uuid import uuid4

    async with _client(app) as ac:
        r = await ac.get(f"/api/v1/actors/{uuid4()}/graph", cookies=cookies)
        assert r.status_code == 404


async def test_graph_truncation_degree_cap_shows_n_of_m(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    root = await _actor(graph_db, "Truncated Root")
    for i in range(7):
        peer = await _actor(graph_db, f"Trunc Peer {i}")
        await _edge(
            graph_db, ("threat_actor", root), ("threat_actor", peer), "shares-infrastructure"
        )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{root}/graph?depth=1", cookies=cookies)
        assert resp.status_code == 200
        g = resp.json()

    # Cap is 5 neighbours per node → showing 5 of 7, honestly flagged.
    nodes = {n["id"]: n for n in g["nodes"]}
    assert len(g["nodes"]) == 6  # root + 5 peers
    rnode = nodes[root]
    assert rnode["truncated"] is True and rnode["degree_total"] == 7
    assert sum(1 for e in g["edges"] if e["src_id"] == root or e["dst_id"] == root) == 5
    assert g["truncated"] is True

    # Deterministic ordering: two fetches render identical edge id sequences.
    async with _client(app) as ac:
        again = (await ac.get(f"/api/v1/actors/{root}/graph?depth=1", cookies=cookies)).json()
    assert [e["id"] for e in g["edges"]] == [e["id"] for e in again["edges"]]


async def test_graph_cycle_guard_and_induced_edges(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _actor(graph_db, "Cycle A")
    b = await _actor(graph_db, "Cycle B")
    c = await _actor(graph_db, "Cycle C")
    for x, y in ((a, b), (b, c), (c, a)):  # triangle — naive expansion would loop forever
        await _edge(graph_db, ("threat_actor", x), ("threat_actor", y), "shares-infrastructure")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/graph?depth=2", cookies=cookies)
        assert resp.status_code == 200
        g = resp.json()

    ids = [n["id"] for n in g["nodes"]]
    assert sorted(ids) == sorted([a, b, c]) and len(ids) == len(set(ids))  # each node once
    assert len(g["edges"]) == 3  # induced subgraph closes the cycle visually


async def test_graph_review_state_filtering(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _actor(graph_db, "Review Root")
    pend = await _actor(graph_db, "Review Pending Peer")
    rej = await _actor(graph_db, "Review Rejected Peer")
    sup = await _actor(graph_db, "Review Suppressed Peer")
    await _edge(graph_db, ("threat_actor", a), ("threat_actor", pend),
                "shares-infrastructure", state="pending")
    await _edge(graph_db, ("threat_actor", a), ("threat_actor", rej),
                "shares-infrastructure", state="rejected")
    await _edge(graph_db, ("threat_actor", a), ("threat_actor", sup),
                "shares-infrastructure", state="suppressed")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/graph?depth=1", cookies=cookies)
        g = resp.json()

    ids = {n["id"] for n in g["nodes"]}
    assert pend in ids and rej not in ids and sup not in ids
    edge = next(e for e in g["edges"])
    assert edge["review_state"] == "pending"  # visible so the canvas can offer review actions


async def test_graph_campaign_nodes_and_edge_shape(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _actor(graph_db, "Campaign Graph Actor")
    camp = await _campaign(graph_db, "Graph Campaign")
    await _edge(graph_db, ("threat_actor", a), ("campaign", camp), "same-campaign")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/graph?depth=1", cookies=cookies)
        g = resp.json()

    nodes = {n["id"]: n for n in g["nodes"]}
    assert nodes[camp]["type"] == "campaign" and nodes[camp]["label"] == "Graph Campaign"
    edge = next(e for e in g["edges"])
    assert edge["edge_type"] == "same-campaign"
    assert {"confidence", "review_state", "src_id", "dst_id"} <= set(edge)


# ------------------------------------------------------------- entity-rooted expansion (P5-06)


async def test_entity_graph_route_supports_campaign_root(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """Canvas expand affordance must work for campaign nodes too — same truncation contract,
    rooted at any graph-resolvable entity type."""
    camp = await _campaign(graph_db, "Expand Camp Root")
    a1 = await _actor(graph_db, "Expand Member One")
    a2 = await _actor(graph_db, "Expand Member Two")
    await _edge(graph_db, ("threat_actor", a1), ("campaign", camp), "same-campaign")
    await _edge(graph_db, ("threat_actor", a2), ("campaign", camp), "same-campaign")

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        r = await ac.get(f"/api/v1/entities/campaign/{camp}/graph?depth=1", cookies=cookies)
        assert r.status_code == 200, r.text
        g = r.json()
        assert g["root_id"] == camp and g["depth"] == 1
        types = {n["type"] for n in g["nodes"]}
        assert types == {"campaign", "threat_actor"}
        labels = {n["label"] for n in g["nodes"]}
        assert {"Expand Member One", "Expand Member Two"} <= labels
        assert len(g["edges"]) == 2


async def test_entity_graph_route_rejects_unknown_type_and_id(graph_db: str, app) -> None:  # type: ignore[no-untyped-def]
    camp = await _campaign(graph_db, "Reject Camp")
    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        r_bad = await ac.get(f"/api/v1/entities/widget/{camp}/graph", cookies=cookies)
        assert r_bad.status_code == 422

        import uuid

        r_missing = await ac.get(
            f"/api/v1/entities/campaign/{uuid.uuid4()}/graph", cookies=cookies
        )
        assert r_missing.status_code == 404
