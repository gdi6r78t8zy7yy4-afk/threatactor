"""P2-04 assessment lineage + ProtectedScope APIs (integration tier).

Assessment creation with evidence links (unknown evidence ⇒ 404), supersede flow with
mandatory override reason, head-vs-lineage listing, immutability of superseded rows, TLP
preservation through the response, and protected-scope CRUD RBAC. Red-first.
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

TEST_DB = "threatactors_assess_api"

USERS: list[tuple[str, str, str, str]] = [
    ("assess-admin@acme.example", "Assess-Admin-Pw1!", "admin", "GREEN"),
    ("assess-analyst@acme.example", "Assess-Analyst-Pw1!", "analyst", "AMBER"),
    ("assess-reader@acme.example", "Assess-Reader-Pw1!", "reader", "CLEAR"),
]

PW = {
    "admin": "Assess-Admin-Pw1!",
    "analyst": "Assess-Analyst-Pw1!",
    "reader": "Assess-Reader-Pw1!",
}


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


@pytest.fixture(scope="module")
def assess_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _assess_env(monkeypatch: pytest.MonkeyPatch, assess_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/13",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


def _client(app):  # type: ignore[no-untyped-def]
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://assess.test")


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    async with _client(app) as ac:
        resp = await ac.post(
            "/api/v1/auth/login",
            json={"email": f"assess-{role}@acme.example", "password": PW[role]},
        )
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies, {"X-CSRF-Token": cookies["csrf_token"]}


async def _mk_actor(app, name: str) -> tuple[str, dict, dict]:  # type: ignore[no-untyped-def]
    cookies, headers = await _login(app, "analyst")
    async with _client(app) as ac:
        r = await ac.post("/api/v1/actors", json={"name": name}, cookies=cookies, headers=headers)
        assert r.status_code == 201, r.text
    return r.json()["id"], cookies, headers


async def _mk_evidence(db: str, tlp: str = "CLEAR") -> str:
    src = await _sql(
        db, "INSERT INTO source (publisher, kind) VALUES ('AssessPub', 'osint') RETURNING id"
    )
    ev = await _sql(
        db,
        "INSERT INTO evidence (summary, source_id, tlp_marking) VALUES ($1, $2, $3::tlp_marking)"
        " RETURNING id",
        f"evidence {tlp}",
        src[0]["id"],
        tlp,
    )
    return str(ev[0]["id"])


ASSESS_BODY: dict[str, Any] = {
    "statement": "Actor targets energy sector via spear-phishing.",
    "rationale": "Three corroborated reports name the same TTP cluster.",
    "confidence": "probable",
}


# ------------------------------------------------------------------------ create + evidence


async def test_create_assessment_requires_auth(app) -> None:  # type: ignore[no-untyped-def]
    aid, _, _ = await _mk_actor(app, "Assess Auth Actor")
    async with _client(app) as ac:
        resp = await ac.post(f"/api/v1/actors/{aid}/assessments", json=ASSESS_BODY)
    assert resp.status_code == 401


async def test_reader_cannot_create_assessment(app) -> None:  # type: ignore[no-untyped-def]
    aid, _, _ = await _mk_actor(app, "Assess RBAC Actor")
    rcookies, rheaders = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{aid}/assessments",
            json=ASSESS_BODY, cookies=rcookies, headers=rheaders,
        )
    assert resp.status_code == 403


async def test_create_assessment_full_audit_fields(app) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Assess Full Actor")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{aid}/assessments", json=ASSESS_BODY, cookies=cookies, headers=headers
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
    for field in ("statement", "rationale", "confidence", "created_at"):
        assert body[field], f"missing {field}"
    assert body["assessor_type"] == "human"
    assert body["author_email"] == "assess-analyst@acme.example"
    assert body["supersedes_id"] is None


async def test_unknown_evidence_id_is_404(app) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Assess Bad Evidence Actor")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{aid}/assessments",
            json={**ASSESS_BODY, "evidence_ids": ["00000000-0000-0000-0000-000000000000"]},
            cookies=cookies, headers=headers,
        )
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "not_found"


async def test_evidence_link_and_tlp_preserved(app, assess_db: str) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Assess TLP Actor")
    ev = await _mk_evidence(assess_db, tlp="AMBER")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{aid}/assessments",
            json={**ASSESS_BODY, "evidence_ids": [ev]},
            cookies=cookies, headers=headers,
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
    assert [e["id"] for e in body["evidence"]] == [ev]
    assert body["evidence"][0]["tlp_marking"] == "AMBER"  # rule 5: marking survives round-trip


# --------------------------------------------------------------------------- supersede lineage


async def test_supersede_requires_override_reason(app) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Supersede Guard Actor")
    async with _client(app) as ac:
        first = await ac.post(
            f"/api/v1/actors/{aid}/assessments", json=ASSESS_BODY, cookies=cookies, headers=headers
        )
        v1 = first.json()["id"]
        missing = await ac.post(
            f"/api/v1/actors/{aid}/assessments",
            json={**ASSESS_BODY, "supersedes_id": v1},
            cookies=cookies, headers=headers,
        )
    assert missing.status_code == 422
    assert missing.json()["error"]["code"] == "validation_error"


async def test_supersede_creates_head_and_preserves_history(app) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Supersede Chain Actor")
    async with _client(app) as ac:
        v1 = (await ac.post(
            f"/api/v1/actors/{aid}/assessments", json=ASSESS_BODY, cookies=cookies, headers=headers
        )).json()["id"]
        v2_body = {**ASSESS_BODY, "confidence": "highly_likely", "supersedes_id": v1,
                   "override_reason": "new source corroborates higher confidence"}
        v2r = await ac.post(
            f"/api/v1/actors/{aid}/assessments", json=v2_body, cookies=cookies, headers=headers
        )
        assert v2r.status_code == 201, v2r.text
        v2 = v2r.json()
        v2_id = v2["id"]
        assert v2["supersedes_id"] == v1

        heads = await ac.get(f"/api/v1/actors/{aid}/assessments", cookies=cookies)
        full = await ac.get(
            f"/api/v1/actors/{aid}/assessments?include_superseded=true", cookies=cookies
        )
    head_ids = [a["id"] for a in heads.json()["items"]]
    assert head_ids == [v2_id]  # v1 no longer current
    full_ids = {a["id"]: a for a in full.json()["items"]}
    assert set(full_ids) == {v1, v2_id}
    assert full_ids[v1]["supersedes_id"] is None  # old row immutable: original lineage intact


async def test_supersede_unknown_parent_is_404(app) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Supersede Ghost Actor")
    async with _client(app) as ac:
        resp = await ac.post(
            f"/api/v1/actors/{aid}/assessments",
            json={**ASSESS_BODY, "supersedes_id": "00000000-0000-0000-0000-000000000000",
                  "override_reason": "test"},
            cookies=cookies, headers=headers,
        )
    assert resp.status_code == 404


async def test_assessments_are_immutable_no_update_or_delete_routes() -> None:
    # The contract: no PATCH/PUT/DELETE surface exists for assessments at all — supersede is
    # the only revision mechanism and old rows stay addressable in lineage queries.
    from app.main import create_app

    probe = create_app()
    methods_per_path = {
        p: {m.upper() for m in ops}
        for p, ops in probe.openapi()["paths"].items()
        if "/assessments" in p
    }
    assert set(methods_per_path) == {"/api/v1/actors/{actor_id}/assessments"}
    assert methods_per_path["/api/v1/actors/{actor_id}/assessments"] == {"GET", "POST"}


# --------------------------------------------------------------------------- protected scope


async def test_protected_scope_reader_denied_write(app) -> None:  # type: ignore[no-untyped-def]
    rcookies, rheaders = await _login(app, "reader")
    async with _client(app) as ac:
        denied = await ac.post(
            "/api/v1/protected-scopes", json={"kind": "sector", "value": "energy"},
            cookies=rcookies, headers=rheaders,
        )
    assert denied.status_code == 403


async def test_protected_scope_analyst_adds_admin_deletes(app) -> None:  # type: ignore[no-untyped-def]
    acookies, aheaders = await _login(app, "analyst")
    admin_cookies, admin_headers = await _login(app, "admin")
    async with _client(app) as ac:
        added = await ac.post(
            "/api/v1/protected-scopes", json={"kind": "sector", "value": "water"},
            cookies=acookies, headers=aheaders,
        )
        assert added.status_code == 201, added.text
        sid = added.json()["id"]

        dup = await ac.post(
            "/api/v1/protected-scopes", json={"kind": "sector", "value": "water"},
            cookies=acookies, headers=aheaders,
        )
        assert dup.status_code == 409

        bad_kind = await ac.post(
            "/api/v1/protected-scopes", json={"kind": "vibes", "value": "x"},
            cookies=acookies, headers=aheaders,
        )
        assert bad_kind.status_code == 422

        analyst_del = await ac.delete(
            f"/api/v1/protected-scopes/{sid}", cookies=acookies, headers=aheaders
        )
        assert analyst_del.status_code == 403

        listed = await ac.get("/api/v1/protected-scopes", cookies=acookies)
        assert sid in [i["id"] for i in listed.json()["items"]]

        admin_del = await ac.delete(
            f"/api/v1/protected-scopes/{sid}", cookies=admin_cookies, headers=admin_headers
        )
        assert admin_del.status_code == 204
        after = await ac.get("/api/v1/protected-scopes", cookies=acookies)
    assert sid not in [i["id"] for i in after.json()["items"]]


# --------------------------------------------------------------------------- auditing


async def test_mutations_and_denials_audited(app, assess_db: str) -> None:  # type: ignore[no-untyped-def]
    aid, cookies, headers = await _mk_actor(app, "Assess Audited Actor")
    rcookies, rheaders = await _login(app, "reader")
    async with _client(app) as ac:
        created = await ac.post(
            f"/api/v1/actors/{aid}/assessments", json=ASSESS_BODY, cookies=cookies, headers=headers
        )
        assert created.status_code == 201
        denied = await ac.post(
            "/api/v1/protected-scopes", json={"kind": "country", "value": "Nowhere"},
            cookies=rcookies, headers=rheaders,
        )
        assert denied.status_code == 403

    rows = await _sql(
        assess_db,
        "SELECT action FROM audit_log WHERE action IN"
        " ('assessment.created', 'protected_scope.added', 'authz.denied')",
    )
    actions = {r["action"] for r in rows}
    assert {"assessment.created", "authz.denied"} <= actions
