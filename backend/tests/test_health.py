"""Health contract (P1-01): healthz DB-free 200; readyz gates on Postgres AND Redis, no leaks."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.main import create_app

DSN_SECRET = "supersecret-dsn-42"


class _FakeConn:
    def __init__(self, exc: BaseException | None, slow: bool) -> None:
        self._exc = exc
        self._slow = slow

    async def __aenter__(self) -> Any:
        if self._slow:
            await asyncio.sleep(30)
        if self._exc is not None:
            raise self._exc
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False

    async def execute(self, *_args: object, **_kwargs: object) -> Any:
        if self._exc is not None:
            raise self._exc
        return None


class FakeEngine:
    """Stands in for AsyncEngine — the true external boundary (Postgres)."""

    def __init__(self, exc: BaseException | None = None, slow: bool = False) -> None:
        self._exc = exc
        self._slow = slow

    def connect(self) -> _FakeConn:
        return _FakeConn(self._exc, self._slow)


class FakeRedis:
    """Stands in for redis.asyncio.Redis — the true external boundary (Redis)."""

    def __init__(self, exc: BaseException | None = None, slow: bool = False) -> None:
        self._exc = exc
        self._slow = slow

    async def ping(self) -> Any:
        if self._slow:
            await asyncio.sleep(30)
        if self._exc is not None:
            raise self._exc
        return True


async def test_healthz_ok(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert isinstance(body["version"], str) and body["version"]


async def test_healthz_does_not_touch_dependencies(app: FastAPI, client: AsyncClient) -> None:
    """healthz must answer 200 even when every dependency is down (liveness vs readiness)."""

    class ExplodingEngine:
        def connect(self) -> Any:
            raise RuntimeError("engine.connect() must never be called by healthz")

    app.state.db_engine = ExplodingEngine()
    app.state.redis = FakeRedis(exc=ConnectionError("redis down"))

    resp = await client.get("/api/v1/healthz")
    assert resp.status_code == 200


async def test_readyz_ok_when_all_dependencies_up(app: FastAPI, client: AsyncClient) -> None:
    app.state.db_engine = FakeEngine()
    app.state.redis = FakeRedis()

    resp = await client.get("/api/v1/readyz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["checks"] == {"postgres": "ok", "redis": "ok"}


async def test_readyz_503_when_postgres_down(app: FastAPI, client: AsyncClient) -> None:
    app.state.db_engine = FakeEngine(
        exc=OSError(f"connection refused for postgresql+asyncpg://svc:{DSN_SECRET}@db.internal:5432/cti")
    )
    app.state.redis = FakeRedis()

    resp = await client.get("/api/v1/readyz")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "unavailable"
    assert body["checks"]["postgres"] == "error"
    assert body["checks"]["redis"] == "ok"


async def test_readyz_503_when_redis_down(app: FastAPI, client: AsyncClient) -> None:
    app.state.db_engine = FakeEngine()
    app.state.redis = FakeRedis(exc=ConnectionError("redis unreachable"))

    resp = await client.get("/api/v1/readyz")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "unavailable"
    assert body["checks"]["postgres"] == "ok"
    assert body["checks"]["redis"] == "error"


async def test_readyz_never_leaks_dsn_or_exception_text(
    app: FastAPI, client: AsyncClient
) -> None:
    app.state.db_engine = FakeEngine(exc=OSError(f"connect failed: {DSN_SECRET} at db.internal"))

    resp = await client.get("/api/v1/readyz")
    assert resp.status_code == 503
    text = resp.text
    for forbidden in (DSN_SECRET, "db.internal", "postgresql+asyncpg", "connect failed"):
        assert forbidden not in text


async def test_readyz_dependency_timeout_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A hung dependency must yield 'timeout' + 503 within the configured budget."""
    import app.core.config as config_module

    monkeypatch.setenv("HEALTH_CHECK_TIMEOUT_SECONDS", "0.2")
    config_module.get_settings.cache_clear()

    application = create_app()
    async with LifespanManager(application):
        application.state.db_engine = FakeEngine(slow=True)
        application.state.redis = FakeRedis()
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://scaffold.test") as ac:
            resp = await ac.get("/api/v1/readyz")

    assert resp.status_code == 503
    body = resp.json()
    assert body["checks"]["postgres"] == "timeout"
    assert body["status"] == "unavailable"
