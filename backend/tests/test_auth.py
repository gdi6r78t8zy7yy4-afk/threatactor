"""Auth contract (P1-04, ADR-009): cookie sessions + scoped bearer tokens.

Real Postgres (throwaway DB via alembic) and real Redis (db 15). Covers: login cookie flags &
15-min access TTL, argon2 hashing, identical 401s, refresh rotation with family-revoke-on-replay,
logout invalidation, CSRF header enforcement, bearer token issue/revoke, Redis-shared rate limit,
auth-event auditing.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import jwt as pyjwt
import pytest
from asgi_lifespan import LifespanManager
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
TEST_DB = "threatactors_auth_test"
JWT_SECRET = "test-secret-p1-04-" + "x" * 32


def _env_file_value(name: str) -> str:
    from_env = os.environ.get(name)
    if from_env is not None:  # empty string is a valid value (CI runs redis unauthenticated)
        return from_env
    for line in (REPO_ROOT / ".env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise KeyError(f"{name} missing from repo-root .env")


def _pg_params(db: str) -> dict[str, object]:
    return {
        "user": _env_file_value("POSTGRES_USER"),
        "password": _env_file_value("POSTGRES_PASSWORD"),
        "host": "127.0.0.1",
        "port": int(_env_file_value("POSTGRES_PORT")),
        "database": db,
    }


PG_DSN = (
    f"postgresql+asyncpg://{_env_file_value('POSTGRES_USER')}:{_env_file_value('POSTGRES_PASSWORD')}"
    f"@127.0.0.1:{_env_file_value('POSTGRES_PORT')}/{TEST_DB}"
)
REDIS_URL = (
    f"redis://:{_env_file_value('REDIS_PASSWORD')}@127.0.0.1:{_env_file_value('REDIS_PORT')}/15"
)


async def _sql(*stmts: str) -> object:
    async def run() -> object:
        conn = await asyncpg.connect(**_pg_params(TEST_DB))  # type: ignore[arg-type]
        try:
            result: object = None
            for stmt in stmts:
                result = await conn.fetch(stmt)
            return result
        finally:
            await conn.close()

    return await run()


@pytest.fixture(scope="module")
def auth_db() -> Iterator[str]:
    async def create() -> None:
        conn = await asyncpg.connect(**_pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE datname='{TEST_DB}' AND pid <> pg_backend_pid()"
            )
            await conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB}")
            await conn.execute(f"CREATE DATABASE {TEST_DB}")
        finally:
            await conn.close()

    async def drop() -> None:
        conn = await asyncpg.connect(**_pg_params("postgres"))  # type: ignore[arg-type]
        try:
            await conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB}")
        finally:
            await conn.close()

    asyncio.run(create())
    env = os.environ.copy()
    env["DATABASE_URL"] = PG_DSN
    up = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert up.returncode == 0, f"migrate failed: {up.stderr}"

    # Seed admin + analyst users through the app's own hashing service.
    seed = subprocess.run(
        [sys.executable, "-c", SEED_SCRIPT], cwd=BACKEND_ROOT, env={**env, "REDIS_URL": REDIS_URL},
        capture_output=True, text=True, timeout=120,
    )
    assert seed.returncode == 0, f"seed failed: {seed.stderr}"

    yield TEST_DB
    asyncio.run(drop())


SEED_SCRIPT = """
import asyncio, os
from sqlalchemy.ext.asyncio import create_async_engine
from app.services.auth_service import create_user
async def main():
    engine = create_async_engine(os.environ["DATABASE_URL"])
    await create_user(
        engine, "admin@acme.example", "Adm1n-S3cret!", role="admin", clearance="GREEN")
    await create_user(
        engine, "analyst@acme.example", "Anal1st-S3cret!", role="analyst", clearance="AMBER")
    await engine.dispose()
asyncio.run(main())
"""


@pytest.fixture(autouse=True)
def _auth_env(monkeypatch: pytest.MonkeyPatch, auth_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", PG_DSN)
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)


@pytest.fixture(autouse=True)
def _clear_rate_limits() -> None:
    """Per-test isolation of the Redis login-rate counter (db 15 only)."""
    import redis as redis_sync

    r = redis_sync.from_url(REDIS_URL, decode_responses=True)
    try:
        for pattern in ("login:rl:*", "refresh:rl:*"):
            for key in r.scan_iter(pattern):
                r.delete(key)
    finally:
        r.close()


@pytest.fixture
async def client(_auth_env: None) -> AsyncClient:  # type: ignore[return]
    from app.main import create_app

    app = create_app()
    async with LifespanManager(app), AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://auth.test"
    ) as ac:
        yield ac


async def _login(client: AsyncClient, email: str = "admin@acme.example",
                 password: str = "Adm1n-S3cret!") -> object:
    return await client.post("/api/v1/auth/login", json={"email": email, "password": password})


def _cookies(resp: object) -> dict[str, str]:
    jar: dict[str, str] = {}
    for cookie in resp.headers.get_list("set-cookie"):  # type: ignore[attr-defined]
        name_value = cookie.split(";")[0]
        if "=" in name_value:
            k, v = name_value.split("=", 1)
            jar[k.strip()] = v.strip()
    return jar


async def test_login_sets_httponly_cookie_with_15min_access_ttl(client: AsyncClient) -> None:
    resp = await _login(client)
    assert resp.status_code == 200, resp.text
    raw_cookies = resp.headers.get_list("set-cookie")
    access_raw = next(c for c in raw_cookies if c.startswith("access_token="))
    assert "HttpOnly" in access_raw and "samesite=strict" in access_raw.lower()
    refresh_raw = next(c for c in raw_cookies if c.startswith("refresh_token="))
    assert "HttpOnly" in refresh_raw
    csrf_raw = next(c for c in raw_cookies if c.startswith("csrf_token="))
    assert "HttpOnly" not in csrf_raw  # readable by the SPA on purpose (double-submit)

    jar = _cookies(resp)
    claims = pyjwt.decode(
        jar["access_token"], JWT_SECRET, algorithms=["HS256"], audience="cti",
        issuer="cti-api",
    )
    assert claims["exp"] - claims["iat"] == 15 * 60
    assert claims["role"] == "admin" and claims["clearance_tlp"] == "GREEN"


async def test_passwords_hashed_with_argon2(client: AsyncClient) -> None:
    await _login(client, email="analyst@acme.example")
    rows = await _sql("SELECT password_hash FROM users WHERE email='admin@acme.example'")
    assert str(rows[0]["password_hash"]).startswith("$argon2")  # type: ignore[index]


async def test_unknown_email_and_wrong_password_are_identical_401s(client: AsyncClient) -> None:
    a = await _login(client, email="ghost@acme.example", password="whatever-1!")
    b = await _login(client, email="admin@acme.example", password="wrong-password-1")
    assert a.status_code == 401 and b.status_code == 401
    assert a.json() == b.json(), "user enumeration via differing error bodies"


async def test_refresh_rotation_and_replay_revokes_whole_family(client: AsyncClient) -> None:
    login = await _login(client)
    jar1 = _cookies(login)

    r1 = await client.post("/api/v1/auth/refresh", cookies={"refresh_token": jar1["refresh_token"]})
    assert r1.status_code == 200, r1.text
    jar2 = _cookies(r1)
    assert jar2["refresh_token"] != jar1["refresh_token"], "rotation must mint a new token"

    # Replay of the rotated-out token: rejected AND revokes every descendant.
    replay = await client.post("/api/v1/auth/refresh",
                               cookies={"refresh_token": jar1["refresh_token"]})
    assert replay.status_code == 401
    after_replay = await client.post("/api/v1/auth/refresh",
                                     cookies={"refresh_token": jar2["refresh_token"]})
    assert after_replay.status_code == 401, "family must be revoked on replay"


async def test_logout_clears_and_invalidates(client: AsyncClient) -> None:
    login = await _login(client)
    jar = _cookies(login)
    out = await client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": jar["access_token"], "csrf_token": jar["csrf_token"]},
        headers={"X-CSRF-Token": jar["csrf_token"]},
    )
    assert out.status_code == 204
    refreshed = await client.post("/api/v1/auth/refresh",
                                  cookies={"refresh_token": jar["refresh_token"]})
    assert refreshed.status_code == 401


async def test_state_changing_cookie_request_requires_csrf_header(client: AsyncClient) -> None:
    login = await _login(client)
    jar = _cookies(login)

    missing = await client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": jar["access_token"], "csrf_token": jar["csrf_token"]},
    )
    assert missing.status_code == 403 and missing.json()["error"]["code"] == "csrf_missing"

    mismatch = await client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": jar["access_token"], "csrf_token": jar["csrf_token"]},
        headers={"X-CSRF-Token": "not-the-token"},
    )
    assert mismatch.status_code == 403

    ok = await client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": jar["access_token"], "csrf_token": jar["csrf_token"]},
        headers={"X-CSRF-Token": jar["csrf_token"]},
    )
    assert ok.status_code == 204


async def test_bearer_token_issue_use_and_immediate_revoke(client: AsyncClient) -> None:
    login = await _login(client)
    jar = _cookies(login)
    auth_headers = {"Authorization": f"Bearer {jar['access_token']}"}

    issued = await client.post(
        "/api/v1/api-tokens",
        headers=auth_headers,
        json={"name": "ci-ingest", "scopes": ["ingest:read"]},
    )
    assert issued.status_code == 201, issued.text
    body = issued.json()
    plaintext = body["token"]
    assert plaintext and body["id"]

    me = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {plaintext}"})
    assert me.status_code == 200 and me.json()["auth_method"] == "bearer"

    revoked = await client.delete(f"/api/v1/api-tokens/{body['id']}", headers=auth_headers)
    assert revoked.status_code == 204

    after = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {plaintext}"})
    assert after.status_code == 401

    # KI-008 close-out: audit rows for issue/revoke must be asserted, not just written.
    rows = await _sql(
        "SELECT action, target_type FROM audit_log"
        " WHERE action LIKE 'api_token.%' ORDER BY created_at"
    )
    actions = [(r["action"], r["target_type"]) for r in rows]  # type: ignore[union-attr]
    assert ("api_token.created", "api_token") in actions
    assert ("api_token.revoked", "api_token") in actions


async def test_reader_cannot_issue_api_tokens(client: AsyncClient) -> None:
    # analyst is not admin → denial; also proves role claim drives authorization.
    login = await _login(client, email="analyst@acme.example", password="Anal1st-S3cret!")
    jar = _cookies(login)
    resp = await client.post(
        "/api/v1/api-tokens",
        headers={"Authorization": f"Bearer {jar['access_token']}"},
        json={"name": "nope", "scopes": ["ingest:read"]},
    )
    assert resp.status_code == 403 and resp.json()["error"]["code"] == "permission_denied"


async def test_login_rate_limit_shared_across_workers(client: AsyncClient) -> None:
    """Redis-backed counter: two independent app instances share the limit → 429."""
    from app.main import create_app

    results = []
    for i in range(10):
        r = await _login(client, email="admin@acme.example", password=f"wrong-{i}-password")
        results.append(r.status_code)
    assert 429 not in results[:5], f"limit tripped too early: {results}"

    # Second worker process equivalent: fresh app instance, same Redis.
    app2 = create_app()
    async with LifespanManager(app2), AsyncClient(
        transport=ASGITransport(app=app2), base_url="http://auth2.test"
    ) as c2:
        r2 = await _login(c2, email="admin@acme.example", password="wrong-10-password")
    assert r2.status_code == 429 and r2.json()["error"]["code"] == "rate_limited"


async def test_auth_events_are_audited(client: AsyncClient) -> None:
    await _login(client, email="ghost@acme.example", password="whatever-1!")
    ok = await _login(client)
    jar = _cookies(ok)
    await client.post("/api/v1/auth/refresh", cookies={"refresh_token": jar["refresh_token"]})

    rows = await _sql(
        "SELECT action FROM audit_log WHERE action LIKE 'auth.%' ORDER BY created_at"
    )
    actions = {r["action"] for r in rows}  # type: ignore[union-attr]
    assert {"auth.login_failed", "auth.login_success", "auth.refresh_rotated"} <= actions


async def test_secure_flag_set_under_production_config(
    monkeypatch: pytest.MonkeyPatch, auth_db: str
) -> None:
    """Production config must mark session cookies Secure (ADR-009)."""
    from app.core.config import get_settings

    monkeypatch.setenv("ENVIRONMENT", "production")
    get_settings.cache_clear()
    try:
        from app.main import create_app

        app = create_app()
        async with LifespanManager(app), AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="https://auth.test",
        ) as ac:
            resp = await _login(ac)
            assert resp.status_code == 200, resp.text
            for raw in resp.headers.get_list("set-cookie"):
                if raw.startswith(("access_token=", "refresh_token=", "csrf_token=")):
                    assert "Secure" in raw, f"missing Secure flag: {raw}"
    finally:
        monkeypatch.setenv("ENVIRONMENT", "test")
        get_settings.cache_clear()


async def test_invalid_bearer_does_not_downgrade_to_cookie(client: AsyncClient) -> None:
    """A presented-but-invalid bearer token must NOT fall back to cookie auth (no downgrade)."""
    login = await _login(client)
    jar = _cookies(login)
    resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer not-a-valid-token"},
        cookies={"access_token": jar["access_token"]},  # valid cookie present, must be ignored
    )
    assert resp.status_code == 401


async def test_refresh_reuse_and_logout_are_audited(client: AsyncClient) -> None:
    """Reuse detection and logout each emit their own audit_log action."""
    login = await _login(client)
    jar = _cookies(login)
    r1 = await client.post("/api/v1/auth/refresh", cookies={"refresh_token": jar["refresh_token"]})
    jar2 = _cookies(r1)
    # Replay the rotated-out token → reuse detection event.
    await client.post("/api/v1/auth/refresh", cookies={"refresh_token": jar["refresh_token"]})
    # Logout with the live session → logout event. CSRF cookie persists from login (refresh
    # rotates access+refresh only), so reuse the login jar's csrf value.
    await client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": jar2["access_token"], "csrf_token": jar["csrf_token"]},
        headers={"X-CSRF-Token": jar["csrf_token"]},
    )

    rows = await _sql("SELECT action FROM audit_log WHERE action LIKE 'auth.%'")
    actions = {r["action"] for r in rows}  # type: ignore[union-attr]
    assert "auth.refresh_reuse_detected" in actions, f"missing reuse event; got {actions}"
    assert "auth.logout" in actions, f"missing logout event; got {actions}"


async def test_login_failure_bodies_are_byte_identical(client: AsyncClient) -> None:
    """Unknown user and wrong password must be byte-for-byte identical (no enumeration)."""
    a = await _login(client, email="ghost2@acme.example", password="whatever-1!")
    b = await _login(client, email="admin@acme.example", password="wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.content == b.content


async def test_refresh_endpoint_is_rate_limited(client: AsyncClient) -> None:
    """Criterion 8 covers auth endpoints plural — brute-forced invalid refresh tokens → 429."""
    codes = []
    for i in range(10):
        r = await client.post("/api/v1/auth/refresh", cookies={"refresh_token": f"guess-{i}"})
        codes.append(r.status_code)
    assert 429 not in codes[:5], f"limit tripped too early: {codes}"
    assert codes[-1] == 429 and r.json()["error"]["code"] == "rate_limited", codes


async def test_api_token_list_endpoint(client: AsyncClient) -> None:
    """Admin lists API tokens WITHOUT secret material; analyst 403; unauth 401."""
    import json as _json

    login = await _login(client)
    jar = _cookies(login)
    created = await client.post(
        "/api/v1/api-tokens",
        cookies={"access_token": jar["access_token"], "csrf_token": jar["csrf_token"]},
        headers={"X-CSRF-Token": jar["csrf_token"]},
        json={"name": "list-probe", "scopes": ["ingest:read"]},
    )
    assert created.status_code == 201, created.text
    plaintext = created.json()["token"]

    rows = await client.get(
        "/api/v1/api-tokens", cookies={"access_token": jar["access_token"]}
    )
    assert rows.status_code == 200, rows.text
    items = rows.json()
    probe = [t for t in items if t["name"] == "list-probe"]
    assert len(probe) == 1 and probe[0]["scopes"] == ["ingest:read"]
    # List view must never expose secret material — plaintext or hash.
    flat = _json.dumps(items)
    assert plaintext not in flat
    assert all("token" not in t and "token_hash" not in t for t in items)

    analyst = await _login(client, email="analyst@acme.example", password="Anal1st-S3cret!")
    ajar = _cookies(analyst)
    denied = await client.get(
        "/api/v1/api-tokens", cookies={"access_token": ajar["access_token"]}
    )
    assert denied.status_code == 403

    anon = await client.get("/api/v1/api-tokens", cookies={"access_token": ""})
    assert anon.status_code == 401


# --- P8-04 (KI-007): refresh rate limiter behind a trusted proxy -------------------------


def _set_proxy_hops(monkeypatch: pytest.MonkeyPatch, hops: int | None) -> None:
    from app.core.config import get_settings

    if hops is None:
        monkeypatch.delenv("TRUSTED_PROXY_HOPS", raising=False)
    else:
        monkeypatch.setenv("TRUSTED_PROXY_HOPS", str(hops))
    get_settings.cache_clear()


async def _hammer_refresh(client: AsyncClient, xff: str | None, attempts: int) -> list[int]:
    codes = []
    for i in range(attempts):
        headers = {"X-Forwarded-For": xff} if xff is not None else {}
        r = await client.post(
            "/api/v1/auth/refresh", cookies={"refresh_token": f"p804-guess-{i}"}, headers=headers
        )
        codes.append(r.status_code)
    return codes


async def test_refresh_rl_ignores_xff_by_default(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, _clear_rate_limits: None
) -> None:
    """hops=0 (default): spoofed rotating XFF must NOT mint fresh buckets — socket IP shared."""
    _set_proxy_hops(monkeypatch, None)
    codes = [
        (
            await client.post(
                "/api/v1/auth/refresh",
                cookies={"refresh_token": f"p804-spoof-{i}"},
                headers={"X-Forwarded-For": f"203.0.113.{i}"},
            )
        ).status_code
        for i in range(7)
    ]
    assert 429 not in codes[:5], f"limit tripped too early: {codes}"
    assert codes[-1] == 429, f"spoofed XFF minted per-IP buckets — default must ignore it: {codes}"


async def test_refresh_rl_honours_xff_at_one_hop(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, _clear_rate_limits: None
) -> None:
    """hops=1: rightmost XFF entry keys the bucket — distinct clients get independent limits."""
    _set_proxy_hops(monkeypatch, 1)
    rotating = [
        (
            await client.post(
                "/api/v1/auth/refresh",
                cookies={"refresh_token": f"p804-rot-{i}"},
                headers={"X-Forwarded-For": f"203.0.113.{i}"},
            )
        ).status_code
        for i in range(6)
    ]
    assert 429 not in rotating, f"independent clients collapsed into one bucket: {rotating}"
    hammered = await _hammer_refresh(client, "198.51.100.7", 6)
    assert hammered[-1] == 429, f"single client never hit its own limit: {hammered}"


async def test_refresh_rl_malformed_xff_falls_back_to_socket_ip(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, _clear_rate_limits: None
) -> None:
    """hops=1 but garbage anywhere in the chain: strict parse → socket-IP fallback, no bypass."""
    _set_proxy_hops(monkeypatch, 1)
    for xff in ("not-an-ip", "203.0.113.1,garbage"):
        codes = await _hammer_refresh(client, xff, 6)
        assert codes[-1] == 429, f"malformed XFF escaped the socket bucket: {xff} → {codes}"


def test_refresh_rl_key_picks_nth_from_right() -> None:
    """Pure-function contract: hops=2 selects 2nd-from-right; short chain falls back."""
    from types import SimpleNamespace

    from app.api.v1.auth import _refresh_rl_key

    def _req(xff: str) -> object:
        return SimpleNamespace(headers={"x-forwarded-for": xff}, client=None)

    settings = SimpleNamespace(trusted_proxy_hops=2)
    key = _refresh_rl_key(_req("1.1.1.1, 2.2.2.2, 3.3.3.3, 4.4.4.4"), settings)  # type: ignore[arg-type]
    assert key == "refresh:rl:3.3.3.3"
    short = _refresh_rl_key(_req("1.1.1.1"), settings)  # chain shorter than hops → fallback
    assert short == "refresh:rl:unknown"
