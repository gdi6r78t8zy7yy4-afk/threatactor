"""Alembic environment — async engine, DATABASE_URL from env (tests/CI) or app settings."""

from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

import sqlalchemy as sa
from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# No ORM models yet — migrations are the schema source of truth until Phase 2 lands models,
# at which point this becomes app.models.Base.metadata for autogenerate.
target_metadata = None


def _url() -> str:
    url = os.environ.get("DATABASE_URL")
    if url:
        return url
    from app.core.config import get_settings

    return get_settings().database_url


def _configure(connection=None) -> None:  # type: ignore[no-untyped-def]
    kwargs: dict[str, object] = {"target_metadata": target_metadata}
    if connection is not None:
        kwargs["connection"] = connection
    else:
        kwargs["url"] = _url()
        kwargs["dialect_opts"] = {"paramstyle": "named"}
    context.configure(**kwargs)


def _run_in_transaction() -> None:
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_offline() -> None:
    _configure()
    _run_in_transaction()


async def _run_online() -> None:
    engine = create_async_engine(_url(), poolclass=sa.NullPool)

    def on_sync_conn(sync_conn: object) -> None:
        _configure(sync_conn)
        _run_in_transaction()

    try:
        async with engine.connect() as conn:
            await conn.run_sync(on_sync_conn)
    finally:
        await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(_run_online())
