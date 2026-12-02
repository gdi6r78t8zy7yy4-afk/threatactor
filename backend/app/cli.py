"""Minimal management CLI (dev/ops convenience). `python -m app.cli <command>`.

seed-users — creates one demo user per role (admin/analyst/reader) with generated passwords
printed once to stdout. Refuses to run under production config.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine


async def _seed_users(database_url: str) -> int:
    from app.services.auth_service import create_user

    # SEED_PASSWORD (dev/e2e only): deterministic password for all seeded users; never printed.
    env_password = os.environ.get("SEED_PASSWORD") or None

    engine_obj = create_async_engine(database_url)
    created = 0
    try:
        for role, clearance in (("admin", "GREEN"), ("analyst", "AMBER"), ("reader", "CLEAR")):
            email = f"seed-{role}@acme.example"
            password = env_password or secrets.token_urlsafe(18) + "-Aa1"
            async with engine_obj.begin() as conn:
                exists = (await conn.execute(
                    text("SELECT 1 FROM users WHERE email = :e"), {"e": email}
                )).first()
            if exists:
                print(f"{email}: exists, skipped")
                continue
            await create_user(engine_obj, email, password, role=role, clearance=clearance)
            if env_password:
                print(f"{email} role={role} clearance={clearance} password=from SEED_PASSWORD env")
            else:
                print(f"{email} role={role} clearance={clearance} password={password}")
            created += 1
    finally:
        await engine_obj.dispose()
    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    parser.add_argument("command", choices=["seed-users"])
    parser.parse_args(argv)  # validates command choice

    if os.environ.get("ENVIRONMENT", "local") == "production":
        print("refusing to seed demo users under production config", file=sys.stderr)
        return 2

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        from app.core.config import get_settings

        database_url = get_settings().database_url
    asyncio.run(_seed_users(database_url))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
