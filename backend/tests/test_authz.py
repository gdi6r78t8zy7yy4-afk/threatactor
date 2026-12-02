"""RBAC + audit contract (P1-05): role×endpoint matrix, denial auditing, append-only audit.

Manifest-driven: every route in the OpenAPI surface must have an explicit expectation per
role in tests/authz_manifest.json; CI fails on drift in either direction. Expectations:
  public   — no auth gate (health/auth entry points); any non-5xx response acceptable
  deny_401 — unauthenticated callers rejected before handler logic
  deny_403 — authenticated but insufficient role, rejected before handler logic
  allowed  — passes the authz layer (asserts NOT 401/403; business outcome may vary)
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[1]
TEST_DB = "threatactors_authz_test"
MANIFEST_PATH = BACKEND_ROOT / "tests" / "authz_manifest.json"

USERS: list[tuple[str, str, str, str]] = [
    ("matrix-admin@acme.example", "Matrix-Admin-Pw1!", "admin", "GREEN"),
    ("matrix-analyst@acme.example", "Matrix-Analyst-Pw1!", "analyst", "AMBER"),
    ("matrix-reader@acme.example", "Matrix-Reader-Pw1!", "reader", "CLEAR"),
]

ROLE_PASSWORD = {email.split("@")[0].removeprefix("matrix-"): pw for email, pw, _, _ in USERS}


async def _sql_async(*stmts: str) -> object:
    async def run() -> object:
        conn = await asyncpg.connect(**pg_params(TEST_DB))  # type: ignore[arg-type]
        try:
            result: object = None
            for stmt in stmts:
                result = await conn.fetch(stmt)
            return result
        finally:
            await conn.close()

    return await run()


def _sql(*stmts: str) -> object:
    return asyncio.run(_sql_async(*stmts))


@pytest.fixture(scope="module")
def authz_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _authz_env(monkeypatch: pytest.MonkeyPatch, authz_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(TEST_DB))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/15",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


def openapi_routes(app) -> set[str]:  # type: ignore[no-untyped-def]
    routes = set()
    for path, ops in app.openapi()["paths"].items():
        for method in ops:
            if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                routes.add(f"{method.upper()} {path}")
    return routes


def load_manifest() -> dict[str, dict[str, str]]:
    return json.loads(MANIFEST_PATH.read_text())  # type: ignore[no-any-return]


# --------------------------------------------------------------------------- manifest shape


def test_manifest_covers_every_openapi_route_exactly(app) -> None:  # type: ignore[no-untyped-def]
    routes = openapi_routes(app)
    declared = set(load_manifest())
    assert routes == declared, (
        f"undeclared routes (CI must fail): {sorted(declared - routes)}; "
        f"stale entries: {sorted(routes - declared)}"
    )


def test_every_manifest_entry_declares_all_roles() -> None:
    manifest = load_manifest()
    for key, entry in manifest.items():
        assert set(entry) == {"unauth", "reader", "analyst", "admin"}, key
        assert all(v in {"public", "deny_401", "deny_403", "allowed"} for v in entry.values()), key


def test_new_route_without_manifest_entry_is_detected() -> None:
    """Proof of the CI mechanism: a route added without a manifest row breaks coverage."""
    from app.main import create_app

    probe = create_app()

    @probe.get("/api/v1/__probe__")  # type: ignore[no-untyped-def]
    async def _probe() -> dict[str, bool]:  # type: ignore[return]
        return {"ok": True}

    assert "GET /api/v1/__probe__" not in load_manifest()
    assert openapi_routes(probe) - set(load_manifest()) == {"GET /api/v1/__probe__"}


# --------------------------------------------------------------------------- matrix execution

PAYLOADS: dict[str, dict[str, object]] = {
    "POST /api/v1/auth/login": {
        "json": {"email": "matrix-admin@acme.example", "password": "Matrix-Admin-Pw1!"}
    },
    "POST /api/v1/api-tokens": {"json": {"name": "matrix-probe", "scopes": ["ingest:read"]}},
    "POST /api/v1/actors": {"json": {"name": f"Matrix Probe Actor {uuid.uuid4()}"}},
    "DELETE /api/v1/api-tokens/{token_id}": {
        "path_sub": {"token_id": str(uuid.uuid4())},
    },
    # Actor routes (P2-03): random ids ⇒ authz layer must pass through to a 404, never 401/403.
    "PATCH /api/v1/actors/{actor_id}": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"description": "matrix probe"},
    },
    "POST /api/v1/actors/{actor_id}/archive": {"path_sub": {"actor_id": str(uuid.uuid4())}},
    "POST /api/v1/actors/{actor_id}/restore": {"path_sub": {"actor_id": str(uuid.uuid4())}},
    "POST /api/v1/actors/{actor_id}/aliases": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"alias": "matrix-alias", "source_name": "Matrix probe"},
    },
    "DELETE /api/v1/actors/{actor_id}/aliases/{alias_id}": {
        "path_sub": {"actor_id": str(uuid.uuid4()), "alias_id": str(uuid.uuid4())},
    },
    "POST /api/v1/actors/{actor_id}/external-ids": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"scheme": "matrix", "value": "probe"},
    },
    "POST /api/v1/actors/{actor_id}/motivations": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"motivation": "espionage", "status": "unknown"},
    },
    "POST /api/v1/actors/{actor_id}/targets": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"target_kind": "sector", "value": "energy"},
    },
    "POST /api/v1/actors/{actor_id}/capabilities": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {"name": "matrix-cap", "tier_confidence": "suspected"},
    },
    # Assessments + protected scopes (P2-04)
    "POST /api/v1/actors/{actor_id}/assessments": {
        "path_sub": {"actor_id": str(uuid.uuid4())},
        "json": {
            "statement": "matrix probe",
            "rationale": "matrix probe rationale",
            "confidence": "probable",
        },
    },
    "POST /api/v1/protected-scopes": {
        "json": {"kind": "organization", "value": f"Matrix Probe Org {uuid.uuid4()}"}
    },
    "DELETE /api/v1/protected-scopes/{scope_id}": {
        "path_sub": {"scope_id": str(uuid.uuid4())},
    },
}


async def _session_for(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    """Login as role → (cookies, headers-with-csrf)."""
    email = f"matrix-{role}@acme.example"
    resp = await app_client(app).post(
        "/api/v1/auth/login", json={"email": email, "password": ROLE_PASSWORD[role]}
    )
    assert resp.status_code == 200, resp.text
    cookies: dict[str, str] = {}
    for raw in resp.headers.get_list("set-cookie"):
        name_value = raw.split(";")[0]
        if "=" in name_value:
            k, v = name_value.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies, {"X-CSRF-Token": cookies["csrf_token"]}


def app_client(app):  # type: ignore[no-untyped-def]

    return AsyncClient(transport=ASGITransport(app=app), base_url="http://authz.test")


async def _call(app, key: str, cookies=None, headers=None) -> int:  # type: ignore[no-untyped-def]
    method, template = key.split(" ", 1)
    payload = dict(PAYLOADS.get(key, {}))
    path_sub = payload.pop("path_sub", None)
    if path_sub:
        for name, value in path_sub.items():
            template = template.replace("{" + name + "}", value)
    async with app_client(app) as ac:
        resp = await ac.request(method, template, cookies=cookies or {}, headers=headers or {},
                                **payload)  # type: ignore[arg-type]
        return resp.status_code


def _manifest_for_collection() -> dict[str, dict[str, str]]:
    return json.loads(MANIFEST_PATH.read_text()) if MANIFEST_PATH.exists() else {}


_MATRIX = [
    pytest.param(key, role, id=f"{key}[{role}]")
    for key, entry in sorted(_manifest_for_collection().items())
    for role in ("unauth", "reader", "analyst", "admin")
]


@pytest.mark.parametrize(("route_key", "role"), _MATRIX)
async def test_matrix_green(route_key: str, role: str, app) -> None:  # type: ignore[no-untyped-def]
    expectation = load_manifest()[route_key][role]
    if role == "unauth":
        cookies, headers = {}, {}
    else:
        cookies, headers = await _session_for(app, role)

    status = await _call(app, route_key, cookies=cookies, headers=headers)

    if expectation == "public":
        assert status < 500, f"{route_key}[{role}] crashed: {status}"
    elif expectation == "deny_401":
        assert status == 401, f"{route_key}[{role}]: expected 401, got {status}"
    elif expectation == "deny_403":
        assert status == 403, f"{route_key}[{role}]: expected 403, got {status}"
    else:  # allowed — must clear the authz layer
        assert status not in (401, 403), f"{route_key}[{role}]: denied with {status}"


async def test_me_returns_200_for_authenticated_roles(app) -> None:  # type: ignore[no-untyped-def]
    for role in ("admin", "analyst", "reader"):
        cookies, _ = await _session_for(app, role)
        assert await _call(app, "GET /api/v1/auth/me", cookies=cookies) == 200


# --------------------------------------------------------------------------- denial auditing


async def test_denied_authorisation_attempt_is_audited(app) -> None:  # type: ignore[no-untyped-def]
    cookies, headers = await _session_for(app, "analyst")
    assert await _call(
        app, "POST /api/v1/api-tokens", cookies=cookies, headers=headers
    ) == 403

    rows = await _sql_async(
        "SELECT actor_user_id, action, target_type, target_id, request_id, created_at "
        "FROM audit_log WHERE action='authz.denied'"
    )
    assert rows and len(rows) >= 1  # type: ignore[arg-type]
    row = rows[0]  # type: ignore[index]
    # Criterion 5 fields: actor id, action, target, request id, timestamp — all populated.
    assert row["actor_user_id"] is not None
    assert row["action"] == "authz.denied"
    assert row["target_type"] and row["target_id"], dict(row)
    assert row["request_id"], f"denial audit missing request id: {dict(row)}"
    assert row["created_at"] is not None


# --------------------------------------------------------------------------- append-only audit


def test_no_audit_mutation_surface(app) -> None:  # type: ignore[no-untyped-def]
    """No API route exposes audit records at all, let alone update/delete."""
    assert not [p for p in app.openapi()["paths"] if "audit" in p.lower()]

    offenders = []
    for py in (BACKEND_ROOT / "app").rglob("*.py"):
        src = py.read_text()
        import re

        if re.search(r"(?i)\b(update|delete)\b[^;\n]*\baudit_log\b", src):
            offenders.append(str(py))
    assert offenders == [], f"audit_log mutation paths found: {offenders}"


# --------------------------------------------------------------------------- seeded roles


def test_seed_cli_creates_all_three_roles() -> None:
    env = {"DATABASE_URL": dsn(TEST_DB), "ENVIRONMENT": "local", "JWT_SECRET": "s" * 64}
    import os

    proc = subprocess.run(
        [sys.executable, "-m", "app.cli", "seed-users"],
        cwd=BACKEND_ROOT, env={**os.environ, **env}, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    rows = _sql("SELECT role FROM users WHERE email LIKE 'seed-%@acme.example'")
    assert sorted(r["role"] for r in rows) == ["admin", "analyst", "reader"]  # type: ignore[index]
