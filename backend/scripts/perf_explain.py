"""P7-02 before/after EXPLAIN harness (docs/PERFORMANCE.md).

Creates a scratch DB, migrates to the state BEFORE 0021_perf_indexes, seeds deterministic
synthetic data at MVP-plus scale, runs each hot-path query three times under
EXPLAIN (ANALYZE, BUFFERS), applies the perf migration and re-runs. Prints a summary table
plus key plan nodes; transcription into docs/PERFORMANCE.md is manual by design — numbers
recorded in docs must be copied from real output, never paraphrased.

Run: .venv/bin/python scripts/perf_explain.py   (needs the local compose Postgres)
"""

from __future__ import annotations

import asyncio
import os
import random
import re
import subprocess
import sys
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import asyncpg

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BACKEND, "tests"))
from db_utils import dsn, pg_params  # noqa: E402

DB = "threatactors_perfexplain"
SEED = 1337
N_ACTORS, N_CAMPAIGNS, N_LINKS, N_RELS, N_VULNS, N_KC = 500, 100, 800, 6000, 800, 3000


def alembic(*args: str) -> None:
    env = os.environ.copy()
    env["DATABASE_URL"] = dsn(DB)
    r = subprocess.run(
        [sys.executable, "-m", "alembic", *args], cwd=BACKEND, env=env,
        capture_output=True, text=True, timeout=180,
    )
    if r.returncode != 0:
        raise SystemExit(f"alembic {' '.join(args)} failed:\n{r.stderr[-600:]}")


async def first_enum_label(conn: asyncpg.Connection, table: str, col: str) -> str:
    udt = await conn.fetchval(
        "SELECT udt_name FROM information_schema.columns"
        " WHERE table_name=$1 AND column_name=$2", table, col,
    )
    label = await conn.fetchval(
        "SELECT e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid"
        " WHERE t.typname=$1 ORDER BY e.enumsortorder LIMIT 1", udt or "",
    )
    return str(label)


async def seed(conn: asyncpg.Connection) -> dict[str, Any]:
    rng = random.Random(SEED)
    now = datetime(2026, 12, 1, tzinfo=UTC)

    actor_ids = [uuid.uuid4() for _ in range(N_ACTORS)]
    await conn.executemany(
        "INSERT INTO threat_actor (id, name) VALUES ($1, $2)",
        [(a, f"APT{1000 + i}") for i, a in enumerate(actor_ids)],
    )

    countries = [f"C{i:03d}" for i in range(60)]
    target_rows = []
    for a in actor_ids:
        picked_c = rng.sample(countries, 2)
        picked_s = rng.sample(["Financial", "Energy", "Gov", "Health", "Tech"], 2)
        target_rows += [(a, "country", c) for c in picked_c]
        target_rows += [(a, "sector", s) for s in picked_s]
    await conn.executemany(
        "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1, $2::target_kind, $3)",
        target_rows,
    )

    campaign_ids = [uuid.uuid4() for _ in range(N_CAMPAIGNS)]
    await conn.executemany(
        "INSERT INTO campaign (id, name, is_active) VALUES ($1, $2, $3)",
        [(c, f"Op {name} {i}", rng.random() < 0.4)
         for i, c in enumerate(campaign_ids)
         for name in [rng.choice(["Nightfall", "Dusk", "Aurora", "Cinder", "Vega"])]],
    )
    link_rows = []
    for _ in range(N_LINKS):
        link_rows.append((
            rng.choice(actor_ids), rng.choice(campaign_ids),
            now - timedelta(days=rng.randint(1, 900)),
        ))
    await conn.executemany(
        "INSERT INTO actor_campaign (actor_id, campaign_id, added_at)"
        " VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", link_rows,
    )

    edge_type = await conn.fetchval("SELECT id FROM edge_type_registry LIMIT 1")  # asyncpg UUID
    review_state = await first_enum_label(conn, "relationship", "review_state")
    confidence = await first_enum_label(conn, "relationship", "confidence")
    rel_rows: set[tuple[uuid.UUID, uuid.UUID]] = set()
    hub = actor_ids[0]
    while len(rel_rows) < N_RELS:
        a, b = rng.sample(actor_ids, 2)
        if rng.random() < 0.05:  # make actor 0 the hub so graph expansion has real fan-out
            a, b = hub, rng.choice(actor_ids[1:])
        rel_rows.add((a, b))
    await conn.executemany(
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, review_state, created_by, created_at)"
        " VALUES ('threat_actor', $1, 'threat_actor', $2, $3, $4::confidence_tier,"
        " $5::review_state, 'perf-seed', $6)",
        [(a, b, edge_type, confidence, review_state,
          now - timedelta(days=rng.randint(0, 720)))
         for a, b in list(rel_rows)[:N_RELS]],
    )

    await conn.executemany(
        "INSERT INTO known_vulnerability (cve_id, vendor, product, name, date_added,"
        " ransomware, source_name, collected_at)"
        " VALUES ($1, $2, $3, $4, $5, $6, 'perf-seed', $7)",
        [(f"CVE-{2015 + i % 11}-{10000 + i:05d}", f"Vendor{i % 30}", f"Product{i % 80}",
          f"Vuln {i}", date(2015, 1, 1) + timedelta(days=i * 2), rng.random() < 0.1, now)
         for i in range(N_VULNS)],
    )

    kc_stage = await first_enum_label(conn, "killchain_observation", "stage")
    kc_state = await first_enum_label(conn, "killchain_observation", "observation_state")
    await conn.executemany(
        "INSERT INTO killchain_observation (subject_type, subject_id, stage,"
        " observation_state) VALUES ('threat_actor', $1, $2::kc_stage, $3::kc_observation_state)",
        [(rng.choice(actor_ids), kc_stage, kc_state) for _ in range(N_KC)],
    )
    await conn.execute("ANALYZE")
    return {"hub": hub}


def queries(hub: uuid.UUID) -> dict[str, tuple[str, dict[str, Any]]]:
    graph_sql = (
        "SELECT r.id, r.src_type, r.src_id, r.dst_type, r.dst_id,"
        " r.confidence::text AS confidence, r.review_state, e.slug AS edge_type, r.created_at"
        " FROM relationship r JOIN edge_type_registry e ON e.id = r.edge_type_id"
        " WHERE r.review_state IN ('accepted', 'pending')"
        "   AND ((r.src_type = 'threat_actor' AND r.src_id = CAST(:i AS uuid))"
        "     OR (r.dst_type = 'threat_actor' AND r.dst_id = CAST(:i AS uuid)))"
        " ORDER BY r.created_at ASC, r.id ASC"
    )
    timeline_sql = (
        "SELECT ac.campaign_id::text AS cid,"
        " min(ac.added_at) AS first_seen, max(ac.added_at) AS last_seen,"
        " jsonb_agg(jsonb_build_object('id', ta.id::text, 'name', ta.name)"
        " ORDER BY ta.name ASC) AS actors"
        " FROM actor_campaign ac"
        " JOIN threat_actor ta ON ta.id = ac.actor_id AND ta.is_active"
        " GROUP BY ac.campaign_id"
    )
    corr_sql = (
        "SELECT ac.actor_id::text AS aid, ac.campaign_id::text AS cid,"
        " a.name AS actor_name, c.name AS campaign_name, ac.note"
        " FROM actor_campaign ac"
        " JOIN threat_actor a ON a.id = ac.actor_id"
        " JOIN campaign c ON c.id = ac.campaign_id"
    )
    targeting_sql = (
        "SELECT t.target_kind::text AS kind, t.value, count(*) AS n"
        " FROM actor_target t JOIN threat_actor a ON a.id = t.actor_id AND a.is_active"
        " WHERE t.target_kind IN ('country', 'sector')"
        "   AND (t.target_kind = 'sector'"
        "        OR NOT CAST(:by_sector AS boolean)"
        "        OR EXISTS ("
        "            SELECT 1 FROM actor_target s"
        "            WHERE s.actor_id = t.actor_id"
        "              AND s.target_kind = 'sector' AND s.value = :sector))"
        " GROUP BY t.target_kind, t.value"
        " ORDER BY count(*) DESC, t.value ASC"
    )
    vuln_sql = (
        "SELECT v.id::text AS id, v.cve_id, v.vendor, v.product, v.name, v.date_added,"
        " v.due_date, v.ransomware"
        " FROM known_vulnerability v"
        " LEFT JOIN cve_enrichment e ON e.cve_id = v.cve_id"
        " ORDER BY v.date_added DESC, v.cve_id ASC LIMIT 50 OFFSET 0"
    )
    topactors_sql = (
        "SELECT a.id::text AS actor_id, a.name, count(k.id)::int AS n_obs"
        " FROM threat_actor a"
        " JOIN killchain_observation k"
        "   ON k.subject_type = 'threat_actor' AND k.subject_id = a.id"
        "  AND k.created_at >= now() - interval '90 days'"
        " WHERE a.is_active"
        " GROUP BY a.id, a.name"
        " ORDER BY LEAST(100, 20 * count(k.id)) DESC, a.name ASC LIMIT 5"
    )
    search_sql = (
        "SELECT a.id::text AS id, a.name FROM threat_actor a"
        " WHERE (a.name ILIKE '%' || :q || '%'"
        "   OR EXISTS (SELECT 1 FROM actor_alias al"
        "     WHERE al.actor_id = a.id AND al.alias ILIKE '%' || :q || '%'))"
        " ORDER BY a.name ASC LIMIT 25"
    )
    hub_s = str(hub)
    return {
        "graph_expansion (hub actor)": (graph_sql, {"i": hub_s}),
        "correlation_candidates (full join)": (corr_sql, {}),
        "campaign_timeline_aggregation": (timeline_sql, {}),
        "targeting_summary (unfiltered)": (targeting_sql, {"by_sector": False, "sector": ""}),
        "targeting_summary (sector=Financial)": (
            targeting_sql, {"by_sector": True, "sector": "Financial"}),
        "vuln_overview page 1": (vuln_sql, {}),
        "top_actors_by_activity (control — no new index)": (topactors_sql, {}),
        # mirrors actor_service search predicate; seeded DB has no aliases so the EXISTS arm
        # is empty — measures the name-side trgm path specifically.
        "actor_search q='14' (ILIKE contains)": (search_sql, {"q": "14"}),
    }


def to_pg(sql: str, params: dict[str, Any]) -> tuple[str, list[Any]]:
    """SQLAlchemy text() uses :name; asyncpg speaks $n positional. Translate."""
    order: dict[str, int] = {}

    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in order:
            order[name] = len(order) + 1
        return f"${order[name]}"

    out = re.sub(r"(?<!:):([a-z_][a-z0-9_]*)", sub, sql)
    args = [None] * len(order)
    for name, pos in order.items():
        args[pos - 1] = params[name]
    return out, args


async def measure(
    conn: asyncpg.Connection, sql: str, params: dict[str, Any]
) -> tuple[float, list[str]]:
    pg_sql, args = to_pg(sql, params)
    best = float("inf")
    plan_lines: list[str] = []
    for _ in range(3):
        rows = await conn.fetch(f"EXPLAIN (ANALYZE, BUFFERS) {pg_sql}", *args)
        lines = [r["QUERY PLAN"] for r in rows]
        best = min(best, next(float(ln.split(":")[1].split("ms")[0])
                              for ln in lines if "Execution Time" in ln))
        plan_lines = lines
    key_nodes = [ln.strip() for ln in plan_lines[:4]]
    names = (
        "ix_actor_target_kind_value",
        "ix_known_vulnerability_date_added",
        "ix_threat_actor_name_trgm",
    )
    idx_hits = sorted({w for ln in plan_lines for w in names if w in ln})
    return best, key_nodes + [f"index-used: {idx_hits or 'none'}"]


async def run_state(conn: asyncpg.Connection, hub: uuid.UUID) -> dict[str, tuple[float, list[str]]]:
    out = {}
    for name, (sql, params) in queries(hub).items():
        out[name] = await measure(conn, sql, params)
    return out


async def main() -> None:
    p = dict(pg_params("postgres"))
    admin = await asyncpg.connect(**p)  # type: ignore[arg-type]
    await admin.execute(f"DROP DATABASE IF EXISTS {DB}")
    await admin.execute(f"CREATE DATABASE {DB}")
    await admin.close()

    alembic("upgrade", "0020_reports")  # state BEFORE the perf migration
    conn = await asyncpg.connect(**pg_params(DB))  # type: ignore[arg-type]
    meta = await seed(conn)
    before = await run_state(conn, meta["hub"])

    await conn.close()
    alembic("upgrade", "head")  # apply 0021_perf_indexes
    conn = await asyncpg.connect(**pg_params(DB))  # type: ignore[arg-type]
    after = await run_state(conn, meta["hub"])
    await conn.close()

    admin = await asyncpg.connect(**p)  # type: ignore[arg-type]
    await admin.execute(f"DROP DATABASE IF EXISTS {DB}")
    await admin.close()

    print("| query | before ms | after ms | delta | new index used |")
    print("|---|---|---|---|---|")
    for name in before:
        b_ms, _ = before[name]
        a_ms, nodes = after[name]
        hits = [n for n in nodes if n.startswith("index-used")][0].replace("index-used: ", "")
        print(f"| {name} | {b_ms:.2f} | {a_ms:.2f} | {(a_ms - b_ms) / b_ms * 100:+.0f}% | {hits} |")
    print("\n### Key plan nodes (after)\n")
    for name, (_, nodes) in after.items():
        print(f"**{name}**\n```\n" + "\n".join(nodes) + "\n```")


asyncio.run(main())
