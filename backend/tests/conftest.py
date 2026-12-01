"""Shared fixtures — httpx AsyncClient driven through real ASGI lifespan (TEST_STRATEGY.md).

Scaffold tier: settings point at closed local ports; nothing in P1-01 code paths actually
connects. Real Postgres/Redis integration arrives with P1-02/P1-03 per TEST_STRATEGY.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator

# Required config must exist before app modules import. Values are fictional and point at a
# closed port (TEST_STRATEGY: synthetic data only).
os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://scaffold:scaffold@127.0.0.1:59999/scaffold_test"
)
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:59999/0")
os.environ.setdefault("JWT_SECRET", "s" * 64)  # synthetic scaffold secret

import pytest  # noqa: E402
from asgi_lifespan import LifespanManager  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    """Never leak a monkeypatched/cleared settings cache between tests."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def app() -> AsyncIterator[FastAPI]:
    application = create_app()
    async with LifespanManager(application):
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://scaffold.test") as ac:
        yield ac
