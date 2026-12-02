"""P3-06 entity resolution — service-tier tests (unit tier, direct calls, no HTTP).

Covers decision-logic edge paths the API tests can't reach cleanly: conflict-skipped moves,
revert under post-merge collisions, error branches (not-found / already-decided / archived
actor), list filtering and multi-rule evidence aggregation on one pair.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import UUID

import asyncpg
import pytest
from db_utils import dsn, fresh_database, pg_params, seed_users
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.errors import ConflictError, NotFoundError
from app.services.entity_merge_service import (
    approve_candidate,
    deny_candidate,
    list_candidates,
    revert_merge,
    scan_candidates,
)

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_merges_svc"

ADMIN_EMAIL = "merges-svc-admin@acme.example"


@pytest.fixture(scope="module")
def svc_db() -> Iterator[str]:
    def seed(db: str) -> None:
        seed_users(db, [(ADMIN_EMAIL, "MergesSvc-Admin-Pw1!", "admin", "GREEN")])

    yield from fresh_database(TEST_DB, seed=seed)


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _with_engine(db: str, fn: Any) -> Any:  # noqa: ANN401
    engine = create_async_engine(dsn(db))
    try:
        return await fn(engine)
    finally:
        await engine.dispose()


async def _actor(db: str, name: str) -> str:
    rows = await _sql(db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)
    return str(rows[0]["id"])


async def _alias(db: str, aid: str, alias: str) -> None:
    await _sql(
        db, "INSERT INTO actor_alias (actor_id, alias, source_name) VALUES ($1,$2,'test-seed')",
        aid, alias,
    )


async def _extid(db: str, aid: str, scheme: str, value: str) -> None:
    await _sql(db, "INSERT INTO external_id (actor_id, scheme, value) VALUES ($1,$2,$3)",
               aid, scheme, value)


async def _admin_id(db: str) -> str:
    rows = await _sql(db, "SELECT id FROM users WHERE email=$1", ADMIN_EMAIL)
    return str(rows[0]["id"])


async def _open_cand(db: str, a: str, b: str) -> str:
    rows = await _sql(
        db,
        "SELECT id FROM entity_candidate WHERE status='open'"
        " AND LEAST(actor_a,actor_b)=LEAST($1::uuid,$2::uuid)"
        " AND GREATEST(actor_a,actor_b)=GREATEST($1::uuid,$2::uuid)", a, b,
    )
    assert rows, "no open candidate for pair"
    return str(rows[0]["id"])


# --------------------------------------------------------------------------- scan + list


async def test_scan_aggregates_rules_and_lists_with_filter(svc_db: str) -> None:
    a = await _actor(svc_db, "Iron Gate")  # older → winner if merged
    b = await _actor(svc_db, "Tempest")
    await _alias(svc_db, a, "Temp")
    await _alias(svc_db, b, "temp")          # shared_alias (case-insensitive)
    await _alias(svc_db, b, "Iron Gate")     # name_vs_alias

    assert await _with_engine(svc_db, scan_candidates) >= 1

    page = await _with_engine(svc_db, lambda e: list_candidates(e, status_filter="open"))
    pair = [c for c in page["items"] if {c["actor_a"]["id"], c["actor_b"]["id"]} == {a, b}]
    assert len(pair) == 1
    rules = {ev["rule"] for ev in pair[0]["evidence"]}
    assert {"shared_alias", "name_vs_alias"} <= rules
    assert pair[0]["score"] >= 0.85
    assert page["total"] >= 1

    denied = await _with_engine(svc_db, lambda e: list_candidates(e, status_filter="denied"))
    hits = [c for c in denied["items"] if {c["actor_a"]["id"], c["actor_b"]["id"]} == {a, b}]
    assert hits == []


# --------------------------------------------------------------------------- error branches


async def test_approve_deny_error_branches(svc_db: str) -> None:
    admin_uid = await _admin_id(svc_db)
    a = await _actor(svc_db, "Lotus Bloom")
    b = await _actor(svc_db, "Lotus Blossom")
    await _alias(svc_db, b, "Lotus Bloom")   # name_vs_alias link

    assert await _with_engine(svc_db, scan_candidates) >= 1
    cand = UUID(await _open_cand(svc_db, a, b))
    bogus = UUID(int=0)

    with pytest.raises(NotFoundError):
        await _with_engine(svc_db, lambda e: approve_candidate(e, bogus, admin_uid))
    with pytest.raises(NotFoundError):
        await _with_engine(svc_db, lambda e: deny_candidate(e, bogus, admin_uid, None))

    async def deny(e: Any) -> dict[str, Any]:  # noqa: ANN401
        return await deny_candidate(e, cand, admin_uid, "distinct")

    assert (await _with_engine(svc_db, deny))["status"] == "denied"
    with pytest.raises(ConflictError):
        await _with_engine(svc_db, lambda e: approve_candidate(e, cand, admin_uid))


async def test_approve_conflicts_when_actor_archived(svc_db: str) -> None:
    admin_uid = await _admin_id(svc_db)
    a = await _actor(svc_db, "Ocean Lotus")
    b = await _actor(svc_db, "Silk Sandstorm")
    await _alias(svc_db, b, "Ocean Lotus")   # name_vs_alias link

    await _with_engine(svc_db, scan_candidates)
    cand = UUID(await _open_cand(svc_db, a, b))

    await _sql(svc_db, "UPDATE threat_actor SET is_active=false WHERE id=$1", b)
    with pytest.raises(ConflictError):
        await _with_engine(svc_db, lambda e: approve_candidate(e, cand, admin_uid))


# --------------------------------------------------------------------------- move conflicts


async def test_approve_skips_conflicting_rows_then_reverts(svc_db: str) -> None:
    admin_uid = await _admin_id(svc_db)
    w = await _actor(svc_db, "Kimsuky")      # older → winner
    loser = await _actor(svc_db, "Thallium")
    await _alias(svc_db, w, "Thallium")      # name_vs_alias link
    await _alias(svc_db, w, "seoul ransomer")
    await _alias(svc_db, loser, "Seoul Ransomer")  # case-collision → must be SKIPPED
    await _extid(svc_db, loser, "mitre-attack", "G0094")  # unique → moved

    await _with_engine(svc_db, scan_candidates)
    cand = UUID(await _open_cand(svc_db, w, loser))

    async def approve(e: Any) -> dict[str, Any]:  # noqa: ANN401
        return await approve_candidate(e, cand, admin_uid)

    merge = await _with_engine(svc_db, approve)
    md = merge["merge_data"]
    assert any(x["label"].lower() == "seoul ransomer" for x in md["skipped_aliases"])
    assert any(x["label"] == "mitre-attack:G0094" for x in md["moved_external_ids"])

    owners = sorted(str(r["actor_id"]) for r in await _sql(
        svc_db, "SELECT actor_id FROM actor_alias WHERE lower(alias)='seoul ransomer'"
    ))
    # Winner kept its own copy; loser's colliding copy was skipped (untouched).
    assert owners == sorted([w, loser])

    async def revert(e: Any) -> dict[str, Any]:  # noqa: ANN401
        return await revert_merge(e, UUID(merge["id"]), admin_uid)

    out = await _with_engine(svc_db, revert)
    assert out["loser_restored"] is True
    with pytest.raises(ConflictError):
        await _with_engine(svc_db, lambda e: revert_merge(e, UUID(merge["id"]), admin_uid))


async def test_revert_survives_post_merge_collision(svc_db: str) -> None:
    admin_uid = await _admin_id(svc_db)
    w = await _actor(svc_db, "Axiom Miracle")  # older → winner
    loser = await _actor(svc_db, "Miracle Bill")
    await _alias(svc_db, loser, "Axiom Miracle")  # name_vs_alias link

    await _with_engine(svc_db, scan_candidates)
    cand = UUID(await _open_cand(svc_db, w, loser))

    async def approve(e: Any) -> dict[str, Any]:  # noqa: ANN401
        return await approve_candidate(e, cand, admin_uid)

    merge = await _with_engine(svc_db, approve)

    # Post-merge collision (simulated legacy data): the archived loser re-acquires the same
    # alias. Revert must not explode — the conflicting row simply stays on the winner.
    await _alias(svc_db, loser, "Axiom Miracle")

    async def revert(e: Any) -> dict[str, Any]:  # noqa: ANN401
        return await revert_merge(e, UUID(merge["id"]), admin_uid)

    out = await _with_engine(svc_db, revert)
    assert out["loser_restored"] is True
    active = await _sql(svc_db, "SELECT is_active FROM threat_actor WHERE id=$1", loser)
    assert active[0]["is_active"] is True
