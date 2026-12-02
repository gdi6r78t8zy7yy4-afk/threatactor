"""P6-03 TLP export-boundary enforcement (dedicated suite).

A report marked at level X must provably exclude content marked above X. Two independent
controls: write-time rejection of references to higher-marked evidence, and read/export-time
filtering as defence-in-depth for evidence reclassified after drafting. Marking ordering is
defined once in app.core.tlp — this suite asserts behaviour across every marking pair so an
ad-hoc string compare anywhere would fail here.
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

TEST_DB = "threatactors_tlp_boundary"

# Independent oracle — TLP:2024 ordering, deliberately NOT imported from app code.
ORDER = ["CLEAR", "GREEN", "AMBER", "RED"]

USERS: list[tuple[str, str, str, str]] = [
    ("tlpb-admin@acme.example", "TlpB-Admin-Pw1!", "admin", "RED"),
    ("tlpb-analyst@acme.example", "TlpB-Analyst-Pw1!", "analyst", "AMBER"),
]


@pytest.fixture(scope="module")
def tlp_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _tlp_env(monkeypatch: pytest.MonkeyPatch, tlp_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(tlp_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/19",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tlp.test") as ac:
        resp = await ac.post(
            "/api/v1/auth/login",
            json={"email": "tlpb-analyst@acme.example", "password": "TlpB-Analyst-Pw1!"},
        )
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies, {"X-CSRF-Token": cookies["csrf_token"]}


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return await conn.fetch(stmt, *args)
    finally:
        await conn.close()


async def _mk_evidence(db: str, summary: str, tlp: str) -> str:
    src = await _sql(
        db, "INSERT INTO source (publisher, kind) VALUES ('TlpBPub','osint') RETURNING id"
    )
    ev = await _sql(
        db,
        "INSERT INTO evidence (summary, source_id, tlp_marking)"
        " VALUES ($1, $2, CAST($3 AS tlp_marking)) RETURNING id",
        summary, str(src[0]["id"]), tlp,
    )
    return str(ev[0]["id"])


def _body(title: str, tlp: str, ev_ids: list[str]) -> dict[str, Any]:
    return {
        "title": title,
        "report_type": "operational",
        "tlp": tlp,
        "sections": [{
            "heading": "Sourcing",
            "kind": "fact",
            "text": "See cited evidence.",
            "references": [
                {"entity_type": "evidence", "entity_id": e} for e in ev_ids
            ],
        }],
    }


async def test_write_time_rejects_higher_marked_reference(tlp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app)
    red_ev = await _mk_evidence(tlp_db, "Red sourced", "RED")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tlp.test") as ac:
        r = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs,
            json=_body("Clear Report", "CLEAR", [red_ev]),
        )
        assert r.status_code == 422, r.text
        text = r.text.lower()
        assert red_ev.lower() in text and "red" in text

        # Equal-or-lower markings pass.
        amber_ev = await _mk_evidence(tlp_db, "Amber sourced", "AMBER")
        ok = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs,
            json=_body("Amber Report", "AMBER", [amber_ev]),
        )
        assert ok.status_code == 201, ok.text


async def test_marking_matrix_every_pair(tlp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """No ad-hoc compares survive a full ordering sweep."""
    cookies, hdrs = await _login(app)
    ev_by_tlp = {t: await _mk_evidence(tlp_db, f"Ev {t}", t) for t in ORDER}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tlp.test") as ac:
        for rep_i, rep_tlp in enumerate(ORDER):
            for ev_tlp in ORDER:
                r = await ac.post(
                    "/api/v1/reports", cookies=cookies, headers=hdrs,
                    json=_body(f"Matrix {rep_tlp}/{ev_tlp}", rep_tlp, [ev_by_tlp[ev_tlp]]),
                )
                allowed = ORDER.index(ev_tlp) <= rep_i
                assert (r.status_code == 201) is allowed, f"{rep_tlp} <- {ev_tlp}: {r.text}"


async def test_reclassified_evidence_filtered_and_blocks_publish(tlp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app)
    ev = await _mk_evidence(tlp_db, "Was clear", "CLEAR")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tlp.test") as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs,
            json=_body("Drift Report", "CLEAR", [ev]),
        )
        assert created.status_code == 201
        rid = created.json()["id"]

        # Source reclassification after drafting — the boundary must hold anyway.
        await _sql(tlp_db, "UPDATE evidence SET tlp_marking = 'RED' WHERE id = $1", ev)

        detail = (await ac.get(f"/api/v1/reports/{rid}", cookies=cookies)).json()
        refs = detail["sections"][0]["references"]
        assert all(str(r["entity_id"]) != ev for r in refs), "higher-marked ref leaked into render"

        pub = await ac.post(
            f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs
        )
        assert pub.status_code == 409, pub.text
        assert ev.lower() in pub.text.lower() and "red" in pub.text.lower()

        # Down-marking restores eligibility — nothing is permanently poisoned.
        await _sql(tlp_db, "UPDATE evidence SET tlp_marking = 'CLEAR' WHERE id = $1", ev)
        pub2 = await ac.post(
            f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs
        )
        assert pub2.status_code == 200 and pub2.json()["status"] == "published"


async def test_update_path_also_enforces_boundary(tlp_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app)
    red_ev = await _mk_evidence(tlp_db, "Red late", "RED")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://tlp.test") as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs,
            json=_body("Update Guard", "GREEN", []),
        )
        rid = created.json()["id"]

        bad = _body("Update Guard", "GREEN", [red_ev])
        r = await ac.put(
            f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs, json=bad
        )
        assert r.status_code == 422 and red_ev.lower() in r.text.lower()
