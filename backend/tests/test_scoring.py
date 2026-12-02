"""P4-07 Weight-set registry + threat scoring (integration tier). Closes KI-014.

Weight sets are versioned, immutable once created, exactly one active (DB-enforced partial
unique index) and must carry all five fixed dimension keys. Every assessment is pinned to the
active weight set at creation — historical rows keep their pin when a new set activates. The
threat score endpoint returns per-dimension scores with explicit rationale strings; it never
collapses into one opaque number, and dimensions that cannot be honestly computed come back
null with an explanation rather than a fabricated value.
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

TEST_DB = "threatactors_scoring"

USERS: list[tuple[str, str, str, str]] = [
    ("score-admin@acme.example", "Score-Admin-Pw1!", "admin", "GREEN"),
    ("score-analyst@acme.example", "Score-Analyst-Pw1!", "analyst", "AMBER"),
    ("score-reader@acme.example", "Score-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def score_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _score_env(monkeypatch: pytest.MonkeyPatch, score_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(score_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/4",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"score-{role}@acme.example"
    pw = {"admin": "Score-Admin-Pw1!", "analyst": "Score-Analyst-Pw1!",
          "reader": "Score-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://score.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://score.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _seed_actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


def _weights(**over: float) -> dict[str, float]:
    w = {"capability": 0.3, "intent": 0.25, "opportunity": 0.2,
         "target_relevance": 0.15, "activity": 0.1}
    w.update(over)
    return w


# --------------------------------------------------------------------------- registry


async def test_weight_set_registry_single_active_and_validation(
    score_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    cookies, hdrs = await _login(app, "analyst")

    async with _client(app) as ac:
        # Migration seeds v1 active.
        got = await ac.get("/api/v1/weight-sets", cookies=cookies)
        assert got.status_code == 200
        items = got.json()["items"]
        assert len(items) >= 1
        assert [w for w in items if w["is_active"]] == [items[-1]]
        v1 = next(w for w in items if w["version"] == 1)
        assert set(v1["weights"].keys()) == {
            "capability", "intent", "opportunity", "target_relevance", "activity"
        }

        # New version + activation flips the flag atomically; exactly one active remains.
        created = await ac.post(
            "/api/v1/weight-sets", cookies=cookies, headers=hdrs,
            json={"weights": _weights(capability=0.4), "activate": True},
        )
        assert created.status_code == 201, created.text
        v2 = created.json()
        assert v2["version"] == 2 and v2["is_active"] is True

        got2 = await ac.get("/api/v1/weight-sets", cookies=cookies)
        actives = [w for w in got2.json()["items"] if w["is_active"]]
        assert [w["version"] for w in actives] == [2]

        # Missing a fixed dimension key → 422.
        bad = _weights()
        del bad["intent"]
        r_bad = await ac.post(
            "/api/v1/weight-sets", cookies=cookies, headers=hdrs,
            json={"weights": bad, "activate": False},
        )
        assert r_bad.status_code == 422

    audit = await _sql(score_db, "SELECT action FROM audit_log WHERE target_type='weight_set'")
    assert len(audit) >= 1


async def test_reader_cannot_create_weight_sets(score_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        got = await ac.get("/api/v1/weight-sets", cookies=cookies)
        assert got.status_code == 200
        post = await ac.post(
            "/api/v1/weight-sets", cookies=cookies, headers=hdrs,
            json={"weights": _weights(), "activate": False},
        )
        assert post.status_code == 403


# --------------------------------------------------------------------------- scoring


async def test_threat_score_dimension_breakdown_pinned_to_active(
    score_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(score_db, "Scored Actor")

    # Seed deterministic inputs: 3 technique mappings, 1 accepted edge, 2 recent obs.
    await _sql(
        score_db,
        "INSERT INTO attack_technique (technique_id, name, matrix, source_name, collected_at)"
        " VALUES ('T9001','Score Tech A','enterprise','mitre-attack', now()),"
        " ('T9002','Score Tech B','enterprise','mitre-attack', now()),"
        " ('T9003','Score Tech C','enterprise','mitre-attack', now())",
    )
    for tid in ("T9001", "T9002", "T9003"):
        await _sql(
            score_db,
            "INSERT INTO technique_mapping (actor_id, technique_id, technique_name, matrix,"
            " tactic, inference_basis) VALUES ($1,$2,'n','enterprise','exec','analyst')",
            a, tid,
        )
    b = await _seed_actor(score_db, "Scored Peer")
    types = await _sql(
        score_db, "SELECT id FROM edge_type_registry WHERE slug='shares-infrastructure'"
    )
    await _sql(
        score_db,
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, review_state, created_by) VALUES ('threat_actor',$1,'threat_actor',$2,$3,"
        "'assessed','accepted','manual')",
        a, b, str(types[0]["id"]),
    )
    for _ in range(2):
        await _sql(
            score_db,
            "INSERT INTO killchain_observation (subject_type, subject_id, stage,"
            " observation_state) VALUES ('threat_actor',$1,'delivery','observed')",
            a,
        )

    cookies, _hdrs = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/threat-score", cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()

        names = {d["name"] for d in body["dimensions"]}
        assert names == {"capability", "intent", "opportunity", "target_relevance", "activity"}
        # No single opaque number anywhere in the response.
        assert "score" not in body and "composite" not in body

        dims = {d["name"]: d for d in body["dimensions"]}
        for d in dims.values():
            assert isinstance(d["rationale"], str) and len(d["rationale"]) > 10

        # Deterministic formulas over the seeded inputs.
        assert dims["capability"]["score"] == 60  # 3 mappings × 20, capped at 100
        assert "3" in dims["capability"]["rationale"]
        assert dims["opportunity"]["score"] == 25  # 1 accepted edge × 25
        assert dims["activity"]["score"] == 40  # 2 observations in window × 20
        # No assessments → intent honest-null, not zero.
        assert dims["intent"]["score"] is None
        assert "assessment" in dims["intent"]["rationale"].lower()
        # No organizational target profile configured → unassessable.
        assert dims["target_relevance"]["score"] is None

        assert body["weights_version"] >= 1


async def test_assessment_pinned_and_history_survives_reconfiguration(
    score_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a = await _seed_actor(score_db, "Pinned Actor")

    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        ws_items = (await ac.get("/api/v1/weight-sets", cookies=cookies)).json()["items"]
        active_now = next(w["version"] for w in ws_items if w["is_active"])

        ass = await ac.post(
            f"/api/v1/actors/{a}/assessments", cookies=cookies, headers=hdrs,
            json={
                "statement": "Observed intent aligns with financial targeting.",
                "rationale": "Repeated delivery-stage observations against finance victims.",
                "confidence": "highly_likely",
            },
        )
        assert ass.status_code == 201, ass.text
        aid = ass.json()["id"]

        # KI-014 closed: new assessments carry the active weight-set version.
        row = await _sql(
            score_db, "SELECT weights_version FROM assessment WHERE id=$1", aid
        )
        assert int(row[0]["weights_version"]) == active_now

        # Activate a newer set — historical pin must not move.
        created = await ac.post(
            "/api/v1/weight-sets", cookies=cookies, headers=hdrs,
            json={"weights": _weights(intent=0.35), "activate": True},
        )
        assert created.status_code == 201

    row2 = await _sql(score_db, "SELECT weights_version FROM assessment WHERE id=$1", aid)
    assert int(row2[0]["weights_version"]) == active_now  # history stays pinned to what made it

    async with _client(app) as ac:
        resp = await ac.get(f"/api/v1/actors/{a}/threat-score", cookies=cookies)
        assert resp.status_code == 200
        body = resp.json()
        assert body["weights_version"] > active_now
        dims = {d["name"]: d for d in body["dimensions"]}
        # Now an assessment exists → intent computed from its confidence proxy.
        assert dims["intent"]["score"] is not None
