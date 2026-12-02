"""P4-06 Attribution statements + ACH matrix (integration tier).

Attribution is expressed ONLY through attribution_statement: a question, competing hypotheses,
an Analysis of Competing Hypotheses matrix (diagnostic evidence rows × hypothesis columns with
consistency ratings), alternatives considered, and an explicit level whose every change must
carry a rationale. Relationship edges can never become attributions — no endpoint mutates an
edge into one; accepting even an 'attributed-to-claim' edge mints zero statements.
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

TEST_DB = "threatactors_attribution"

USERS: list[tuple[str, str, str, str]] = [
    ("att-admin@acme.example", "Att-Admin-Pw1!", "admin", "GREEN"),
    ("att-analyst@acme.example", "Att-Analyst-Pw1!", "analyst", "AMBER"),
    ("att-reader@acme.example", "Att-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def att_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _att_env(monkeypatch: pytest.MonkeyPatch, att_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(att_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/5",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"att-{role}@acme.example"
    pw = {"admin": "Att-Admin-Pw1!", "analyst": "Att-Analyst-Pw1!",
          "reader": "Att-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://att.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://att.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _seed_evidence(db: str) -> str:
    src = await _sql(
        db, "INSERT INTO source (publisher, kind) VALUES ('AttPub','osint') RETURNING id"
    )
    ev = await _sql(
        db, "INSERT INTO evidence (summary, source_id) VALUES ('att ev', $1) RETURNING id",
        str(src[0]["id"]),
    )
    return str(ev[0]["id"])


def _statement_body(actor_id: str, ev_id: str, **kw: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "question": "Who compromised the payment gateway in October?",
        "subject_actor_id": actor_id,
        "level": "candidate",
        "hypotheses": [
            {"id": "H1", "label": "APT-X (crime-as-cover)"},
            {"id": "H2", "label": "Insider with vendor access"},
        ],
        "ach_matrix": {
            "rows": [
                {"evidence_ref": ev_id,
                 "ratings": {"H1": "consistent", "H2": "inconsistent"}},
                {"evidence_ref": None,
                 "diagnostic": "shared ASN overlap",
                 "ratings": {"H1": "neutral", "H2": "consistent"}},
            ]
        },
        "alternatives_considered": "Pure opportunistic crime — dropped: targeting pattern.",
    }
    body.update(kw)
    return body


# --------------------------------------------------------------------------- create + query


async def test_create_statement_with_ach_and_query_by_actor(
    att_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(att_db, "Attributed Actor")
    ev = await _seed_evidence(att_db)

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs,
            json=_statement_body(a, ev, evidence_ids=[ev]),
        )
        assert created.status_code == 201, created.text
        st = created.json()
        assert st["level"] == "candidate"
        assert [h["id"] for h in st["hypotheses"]] == ["H1", "H2"]
        assert ev in st["evidence_ids"]
        matrix = st["ach_matrix"]
        assert len(matrix["rows"]) == 2

        got = await ac.get(
            "/api/v1/attribution-statements", cookies=cookies, params={"actor_id": a}
        )
        assert got.status_code == 200
        assert [s["id"] for s in got.json()["items"]] == [st["id"]]

        one = await ac.get(f"/api/v1/attribution-statements/{st['id']}", cookies=cookies)
        assert one.status_code == 200
        assert one.json()["question"].startswith("Who compromised")

    audit = await _sql(
        att_db, "SELECT action FROM audit_log WHERE target_type='attribution_statement'"
    )
    assert {"attribution_statement.created"} <= {r["action"] for r in audit}


async def test_validation_branches(att_db: str, app) -> None:  # type: ignore[no-untyped-def]
    a = await _seed_actor(att_db, "Attributed Actor B")
    ev = await _seed_evidence(att_db)

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        # No hypotheses → 422 (ACH needs competing explanations to be ACH).
        r1 = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs,
            json=_statement_body(a, ev, hypotheses=[]),
        )
        assert r1.status_code == 422

        # Duplicate hypothesis ids → 422.
        dup = _statement_body(a, ev)
        dup["hypotheses"].append({"id": "H1", "label": "duplicate"})
        r2 = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs, json=dup,
        )
        assert r2.status_code == 422

        # Matrix rating for an undeclared hypothesis → 422 (matrix must speak to hypotheses).
        bad_matrix = _statement_body(a, ev)
        bad_matrix["ach_matrix"]["rows"][0]["ratings"]["H9"] = "consistent"
        r3 = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs, json=bad_matrix,
        )
        assert r3.status_code == 422

        # Matrix evidence_ref that does not exist → 404.
        ghost = _statement_body(a, ev)
        ghost["ach_matrix"]["rows"][0]["evidence_ref"] = (
            "00000000-0000-0000-0000-000000000095"
        )
        r4 = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs, json=ghost,
        )
        assert r4.status_code == 404

        # Unknown subject actor → 404.
        r5 = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs,
            json=_statement_body("00000000-0000-0000-0000-000000000094", ev),
        )
        assert r5.status_code == 404


# --------------------------------------------------------------------------- level lifecycle


async def test_level_patch_requires_rationale_and_only_level(
    att_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(att_db, "Attributed Actor C")
    ev = await _seed_evidence(att_db)

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs,
            json=_statement_body(a, ev),
        )
        assert created.status_code == 201
        sid = created.json()["id"]

        # Level change without rationale → 422.
        r_nor = await ac.post(
            f"/api/v1/attribution-statements/{sid}/level", cookies=cookies, headers=hdrs,
            json={"level": "reasonable"},
        )
        assert r_nor.status_code == 422

        # With rationale → applied and audited with the rationale.
        ok = await ac.post(
            f"/api/v1/attribution-statements/{sid}/level", cookies=cookies, headers=hdrs,
            json={"level": "reasonable", "rationale": "Two independent corroborations."},
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["level"] == "reasonable"

        # Question/hypotheses are immutable through this endpoint family: PATCH verb on the
        # statement itself is not offered at all.
        patch = await ac.patch(
            f"/api/v1/attribution-statements/{sid}", cookies=cookies, headers=hdrs,
            json={"question": "rewritten"},
        )
        assert patch.status_code == 405

    audit = await _sql(
        att_db,
        "SELECT details FROM audit_log WHERE action='attribution_statement.leveled'"
        " ORDER BY created_at DESC LIMIT 1",
    )
    raw_det = audit[0]["details"]
    det = json.loads(raw_det) if isinstance(raw_det, str) else raw_det
    assert "corroborations" in det["rationale"]


# ------------------------------------------------------- edges can never become attribution


async def test_accepting_claim_edge_never_creates_attribution(
    att_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(att_db, "Edge Claim A")
    b = await _seed_actor(att_db, "Edge Claim B")

    before = await _sql(att_db, "SELECT count(*) AS n FROM attribution_statement")
    n_before = int(before[0]["n"])

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        edge = await ac.post(
            "/api/v1/relationships", cookies=cookies, headers=hdrs,
            json={
                "src_type": "threat_actor", "src_id": a,
                "dst_type": "threat_actor", "dst_id": b,
                "edge_type": "attributed-to-claim", "confidence": "suspected",
                "asserting_party": "Vendor report",
            },
        )
        assert edge.status_code == 201, edge.text
        rid = edge.json()["id"]

        accepted = await ac.post(
            f"/api/v1/relationships/{rid}/review", cookies=cookies, headers=hdrs,
            json={"decision": "accept"},
        )
        assert accepted.status_code == 200

        # No mutation surface exists to promote an edge into attribution.
        patch = await ac.patch(
            f"/api/v1/relationships/{rid}", cookies=cookies, headers=hdrs,
            json={"confidence": "confirmed"},
        )
        assert patch.status_code == 405

    after = await _sql(att_db, "SELECT count(*) AS n FROM attribution_statement")
    assert int(after[0]["n"]) == n_before


async def test_reader_reads_but_cannot_write_or_level(
    att_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(att_db, "Attributed Reader Actor")
    ev = await _seed_evidence(att_db)

    ac_cookies, ac_hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/attribution-statements", cookies=ac_cookies, headers=ac_hdrs,
            json=_statement_body(a, ev),
        )
        assert created.status_code == 201
        sid = created.json()["id"]

    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        got = await ac.get("/api/v1/attribution-statements", cookies=cookies)
        assert got.status_code == 200
        post = await ac.post(
            "/api/v1/attribution-statements", cookies=cookies, headers=hdrs,
            json=_statement_body(a, ev),
        )
        assert post.status_code == 403
        lvl = await ac.post(
            f"/api/v1/attribution-statements/{sid}/level", cookies=cookies, headers=hdrs,
            json={"level": "confident", "rationale": "because"},
        )
        assert lvl.status_code == 403
