#!/usr/bin/env python3
"""Demo data seeder — gives a fresh install something to look at (P7-04).

Usage:  DEMO_PASSWORD=... python scripts/seed_demo.py   (DATABASE_URL must be set; compose sets it)

DEMO_PASSWORD is REQUIRED — there is deliberately no committed default (KI-010). `make seed-demo`
generates a random one and prints it once. Re-running with a different password force-sets the
new password on existing demo users so per-run seeded stacks stay loginable.

Creates one demo user per role plus fictional actors/campaigns/relationships so the
dashboard and graph views render real shapes out of the box. Idempotent — safe to run
repeatedly; existing rows are matched by name/email, never duplicated.

Refuses outright when ENVIRONMENT=production: these are well-known demo credentials
and must never reach a production-labelled database. All content is fictional.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # repo-root/backend on sys.path

from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from app.services.auth_service import create_user, hash_password  # noqa: E402

USERS: list[tuple[str, str, str]] = [
    ("demo-admin@acme.example", "admin", "GREEN"),
    ("demo-analyst@acme.example", "analyst", "AMBER"),
    ("demo-reader@acme.example", "reader", "CLEAR"),
]

# name -> (description, aliases, targets[(kind,value)], capabilities)
ACTORS: dict[str, tuple[str, list[str], list[tuple[str, str]], list[str]]] = {
    "Demo: Nightfall Chorus": (
        "Fictional demo group — financially motivated, opportunistic.",
        ["NC-24", "Evening Static"],
        [("sector", "financial services"), ("country", "NL")],
        ["phishing-as-a-service", "custom loader"],
    ),
    "Demo: Ledger Phantom": (
        "Fictional demo group — shares infrastructure with Nightfall Chorus.",
        ["LP-01"],
        [("sector", "financial services"), ("country", "NL")],
        ["credential harvesting"],
    ),
    "Demo: Quiet Anvil": (
        "Fictional demo group — politically motivated, low sophistication.",
        [],
        [("sector", "government"), ("country", "DE")],
        ["defacement tooling"],
    ),
    "Demo: Paper Kestrel": (
        "Fictional demo group — espionage-flavoured targeting pattern.",
        ["PK APT"],
        [("organization", "Example University"), ("sector", "education")],
        ["custom implant", "watering hole"],
    ),
}

CAMPAIGNS: list[tuple[str, str, list[str]]] = [  # (name, description, actor names)
    ("Demo: Operation Glasshouse", "Fictional demo campaign.",
     ["Demo: Nightfall Chorus", "Demo: Ledger Phantom"]),
    ("Demo: Operation Tideglass", "Fictional demo campaign.", ["Demo: Paper Kestrel"]),
]

# (edge slug, src actor/campaign name, dst name, confidence, rationale)
RELATIONSHIPS: list[tuple[str, str, str, str, str]] = [
    ("shares-infrastructure", "Demo: Nightfall Chorus", "Demo: Ledger Phantom",
     "suspected", "Demo data — shared malware sample hash."),
    ("attributed-to-claim", "Demo: Quiet Anvil", "Demo: Nightfall Chorus",
     "suspected", "Demo data — third-party vendor claim, uncorroborated."),
    ("same-campaign", "Demo: Nightfall Chorus", "Demo: Operation Glasshouse",
     "assessed", "Demo data — analyst assessment for graph demo."),
]


async def seed(database_url: str, demo_password: str) -> None:
    engine = create_async_engine(database_url)
    try:
        users: dict[str, str] = {}  # email -> id
        async with engine.begin() as conn:
            for email, _, _ in USERS:
                row = (await conn.execute(
                    text("SELECT id FROM users WHERE lower(email) = lower(:e)"),
                    {"e": email},
                )).first()
                if row is not None:
                    users[email] = str(row[0])

        new_hash = hash_password(demo_password)
        for email, role, clearance in USERS:
            if email not in users:
                users[email] = await create_user(
                    engine, email, demo_password, role=role, clearance=clearance)
            else:
                # Force-set (KI-010): per-run random passwords from e2e/clean-clone must apply
                # to rows seeded by an earlier run — idempotency covers content, not secrets.
                async with engine.begin() as conn:
                    await conn.execute(
                        text("UPDATE users SET password_hash = :h WHERE id = CAST(:i AS uuid)"),
                        {"h": new_hash, "i": users[email]},
                    )

        actors: dict[str, str] = {}  # name -> id
        async with engine.begin() as conn:
            for name, (desc, _, _, _) in ACTORS.items():
                row = (await conn.execute(
                    text("SELECT id FROM threat_actor WHERE lower(name) = lower(:n)"),
                    {"n": name},
                )).first()
                if row is None:
                    row = (await conn.execute(
                        text("INSERT INTO threat_actor (name, description)"
                             " VALUES (:n, :d) RETURNING id"),
                        {"n": name, "d": desc},
                    )).first()
                actors[name] = str(row[0])

            for name, (_, aliases, targets, caps) in ACTORS.items():
                aid = actors[name]
                for alias in aliases:
                    await conn.execute(
                        text("INSERT INTO actor_alias (actor_id, alias, source_name)"
                             " VALUES (:a, :al, :s) ON CONFLICT DO NOTHING"),
                        {"a": aid, "al": alias, "s": "seed:demo"},
                    )
                for kind, value in targets:
                    await conn.execute(
                        text("INSERT INTO actor_target (actor_id, target_kind, value)"
                             " VALUES (:a, :k, :v) ON CONFLICT DO NOTHING"),
                        {"a": aid, "k": kind, "v": value},
                    )
                for cap in caps:
                    # actor_capability has no unique constraint — guard existence instead
                    await conn.execute(
                        text("""INSERT INTO actor_capability (actor_id, name)
                                SELECT :a, :c WHERE NOT EXISTS (SELECT 1 FROM actor_capability
                                  WHERE actor_id = :a AND lower(name) = lower(:c))"""),
                        {"a": aid, "c": cap},
                    )

            campaigns: dict[str, str] = {}
            analyst_id = users["demo-analyst@acme.example"]
            for name, desc, _ in CAMPAIGNS:
                row = (await conn.execute(
                    text("SELECT id FROM campaign WHERE lower(name) = lower(:n)"),
                    {"n": name},
                )).first()
                if row is None:
                    row = (await conn.execute(
                        text("INSERT INTO campaign (name, description, created_by)"
                             " VALUES (:n, :d, :u) RETURNING id"),
                        {"n": name, "d": desc, "u": analyst_id},
                    )).first()
                campaigns[name] = str(row[0])

            for cname, _, actor_names in CAMPAIGNS:
                for aname in actor_names:
                    await conn.execute(
                        text("INSERT INTO actor_campaign (campaign_id, actor_id)"
                             " VALUES (:c, :a) ON CONFLICT DO NOTHING"),
                        {"c": campaigns[cname], "a": actors[aname]},
                    )

            for slug, src_name, dst_name, conf, rationale in RELATIONSHIPS:
                edge = (await conn.execute(
                    text("SELECT id FROM edge_type_registry WHERE slug = :s"),
                    {"s": slug},
                )).first()
                if edge is None:
                    raise SystemExit(f"edge type '{slug}' missing — DB not at head?")
                dst_id = actors.get(dst_name) or campaigns[dst_name]
                await conn.execute(
                    # CAST() not ::x — asyncpg dialect reserves ':' for bind params,
                    # and 'x::uuid' parses as a parameter reference.
                    text("""INSERT INTO relationship (src_type, src_id, dst_type, dst_id,
                              edge_type_id, confidence, created_by, rationale)
                            SELECT :st, CAST(:si AS uuid), :dt, CAST(:di AS uuid),
                                   CAST(:e AS uuid), CAST(:c AS confidence_tier),
                                   :cb, :r
                            WHERE NOT EXISTS (SELECT 1 FROM relationship
                              WHERE src_id = CAST(:si AS uuid) AND dst_id = CAST(:di AS uuid)
                                AND edge_type_id = CAST(:e AS uuid))"""),
                    {"st": "threat_actor", "si": actors[src_name],
                     "dt": "campaign" if dst_name in campaigns else "threat_actor",
                     "di": dst_id, "e": str(edge[0]), "c": conf, "r": rationale,
                     "cb": "seed:demo"},
                )
    finally:
        await engine.dispose()


def main() -> int:
    env = os.environ.get("ENVIRONMENT", "local").strip().lower()
    if env == "production":
        print("seed_demo: REFUSING to run with ENVIRONMENT=production — demo credentials"
              " must never enter a production database.", file=sys.stderr)
        return 2
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        print("seed_demo: DATABASE_URL is required", file=sys.stderr)
        return 2
    demo_password = os.environ.get("DEMO_PASSWORD", "")
    if not demo_password:
        print(
            "seed_demo: DEMO_PASSWORD is required — there is no committed default (KI-010).\n"
            "  e.g.  DEMO_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
            " make seed-demo",
            file=sys.stderr,
        )
        return 2

    asyncio.run(seed(url, demo_password))
    print(f"seed_demo: demo content ensured ({len(USERS)} users, {len(ACTORS)} actors,"
          f" {len(CAMPAIGNS)} campaigns, {len(RELATIONSHIPS)} relationships)")
    print("seed_demo: DEMO credentials only — log in as demo-admin|demo-analyst|demo-reader"
          "@acme.example with the DEMO_PASSWORD you supplied (never use outside a demo DB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
