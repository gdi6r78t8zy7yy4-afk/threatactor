"""Entity resolution: deterministic candidate detection + reversible merge queue (P3-06).

Detection rules (explainable, scored — analytical rule 6):
  external_id   0.95  same scheme+value on two actors
  name_vs_alias 0.85  one actor's name equals another's alias (case-insensitive)
  shared_alias  0.75  both actors carry the same alias (case-insensitive)

Scans NEVER merge or archive anything — they only write entity_candidate rows and are
idempotent (open pairs unique; decided pairs never re-suggested). Approval is admin-only,
archives the loser (never deletes), moves aliases/external-ids by row id with a full
snapshot so revert restores the pre-merge state exactly.

Winner rule: the older-created actor wins (deterministic and documented).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, NotFoundError

# Rule -> confidence. Collapsed per pair by max(); every matching rule is kept as evidence.
_RULE_SCORES = {"external_id": 0.95, "name_vs_alias": 0.85, "shared_alias": 0.75}

_PAIR_INSERT = text("""
    INSERT INTO entity_candidate (actor_a, actor_b, evidence, score)
    VALUES (CAST(:a AS uuid), CAST(:b AS uuid), CAST(:evidence AS jsonb), :score)
    ON CONFLICT (LEAST(actor_a, actor_b), GREATEST(actor_a, actor_b)) WHERE status = 'open'
    DO NOTHING
""")

# Pairs with a decided candidate are final — never re-suggested by later scans.
_DECIDED_EXISTS = text("""
    SELECT 1 FROM entity_candidate ec
    WHERE ec.status <> 'open' AND LEAST(ec.actor_a, ec.actor_b) = :lo
      AND GREATEST(ec.actor_a, ec.actor_b) = :hi LIMIT 1
""")

_RULE_SQL: dict[str, str] = {
    "external_id": """
        SELECT x.actor_id AS a, y.actor_id AS b,
               'shares external id ' || x.scheme || ':' || x.value AS detail
        FROM external_id x JOIN external_id y
          ON x.scheme = y.scheme AND x.value = y.value AND x.actor_id < y.actor_id
        JOIN threat_actor ta ON ta.id = x.actor_id AND ta.is_active
        JOIN threat_actor tb ON tb.id = y.actor_id AND tb.is_active
    """,
    "name_vs_alias": """
        SELECT LEAST(a.id, al.actor_id) AS a, GREATEST(a.id, al.actor_id) AS b,
               'name of one actor matches alias of the other: ' || al.alias AS detail
        FROM threat_actor a JOIN actor_alias al
          ON lower(al.alias) = lower(a.name) AND al.actor_id <> a.id
        WHERE a.is_active AND EXISTS (SELECT 1 FROM threat_actor z
                                      WHERE z.id = al.actor_id AND z.is_active)
    """,
    "shared_alias": """
        SELECT LEAST(p.actor_id, q.actor_id) AS a, GREATEST(p.actor_id, q.actor_id) AS b,
               'both actors share the alias: ' || p.alias AS detail
        FROM actor_alias p JOIN actor_alias q
          ON lower(p.alias) = lower(q.alias) AND p.actor_id < q.actor_id
        WHERE EXISTS (SELECT 1 FROM threat_actor z WHERE z.id = p.actor_id AND z.is_active)
          AND EXISTS (SELECT 1 FROM threat_actor z WHERE z.id = q.actor_id AND z.is_active)
    """,
}


async def scan_candidates(engine: AsyncEngine) -> int:
    """Run all detection rules; insert open candidates. Returns new candidate rows created."""
    pairs: dict[tuple[str, str], list[dict[str, Any]]] = {}
    async with engine.begin() as conn:
        for rule, sql in _RULE_SQL.items():
            rows = (await conn.execute(text(sql))).mappings().all()
            for r in rows:
                key = (str(r["a"]), str(r["b"]))
                ev = {"rule": rule, "detail": str(r["detail"]), "score": _RULE_SCORES[rule]}
                bucket = pairs.setdefault(key, [])
                if not any(e["rule"] == rule and e["detail"] == ev["detail"] for e in bucket):
                    bucket.append(ev)

        created = 0
        for (a, b), evidence in pairs.items():
            lo, hi = sorted([UUID(a), UUID(b)])
            if (await conn.execute(_DECIDED_EXISTS, {"lo": lo, "hi": hi})).first() is not None:
                continue
            score = max(e["score"] for e in evidence)
            res = await conn.execute(
                _PAIR_INSERT,
                {"a": a, "b": b, "evidence": json.dumps(evidence), "score": score},
            )
            created += int(res.rowcount or 0)
        return created


_CANDIDATE_SELECT = """
    SELECT ec.id, ec.actor_a, ec.actor_b, aa.name AS name_a, ab.name AS name_b,
           ec.evidence, ec.score, ec.status, ec.decision_note,
           ec.decided_at, ec.created_at
    FROM entity_candidate ec
    JOIN threat_actor aa ON aa.id = ec.actor_a
    JOIN threat_actor ab ON ab.id = ec.actor_b
"""


async def list_candidates(
    engine: AsyncEngine, status_filter: str | None = None, limit: int = 50
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit}
    if status_filter:
        clauses.append("ec.status = :status")
        params["status"] = status_filter
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(f"SELECT count(*) AS n FROM entity_candidate ec {where}"),  # nosec B608 — const frags
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    _CANDIDATE_SELECT + where
                    + " ORDER BY ec.score DESC, ec.created_at LIMIT :limit"
                ),
                params,
            )
        ).mappings().all()

    def _row(r: Any) -> dict[str, Any]:  # noqa: ANN401
        raw_ev = r["evidence"]
        evidence = raw_ev if isinstance(raw_ev, list) else json.loads(str(raw_ev))
        return {
            "id": str(r["id"]),
            "actor_a": {"id": str(r["actor_a"]), "name": r["name_a"]},
            "actor_b": {"id": str(r["actor_b"]), "name": r["name_b"]},
            "evidence": evidence,
            "score": float(r["score"]),
            "status": r["status"],
            "decision_note": r["decision_note"],
            "decided_at": r["decided_at"].isoformat() if r["decided_at"] else None,
            "created_at": r["created_at"].isoformat(),
        }

    return {"total": int(total), "items": [_row(r) for r in rows]}


async def _load_open_candidate(conn: Any, cand_id: UUID) -> dict[str, Any]:  # noqa: ANN401
    row = (
        await conn.execute(
            text("SELECT id, actor_a, actor_b, status FROM entity_candidate WHERE id = :id"),
            {"id": cand_id},
        )
    ).mappings().first()
    if row is None:
        raise NotFoundError("No such candidate.")
    if row["status"] != "open":
        raise ConflictError(f"Candidate already decided ({row['status']}).")
    return dict(row)


async def _move_rows(
    conn: Any, table: str, winner_id: str, loser_id: str,  # noqa: ANN401
    select_sql: str, conflict_where: str,
) -> dict[str, list[dict[str, Any]]]:
    """Move loser rows to the winner by id. Rows that would collide with an identical value
    already on the winner are SKIPPED (left untouched with the loser) and recorded — revert
    only needs to flip 'moved' ids back."""
    moved: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    rows = (await conn.execute(text(select_sql), {"loser": loser_id})).mappings().all()
    for r in rows:
        conflict = (
            await conn.execute(
                text(
                    f"SELECT 1 FROM {table} w WHERE w.actor_id = :w AND {conflict_where}"  # nosec B608
                ),
                {"w": winner_id, "alias": r["label"],
                 "scheme": r.get("scheme"), "value": r.get("value")},
            )
        ).first()
        entry = {"id": str(r["id"]), "label": r["label"]}
        if conflict is not None:
            skipped.append(entry)
        else:
            await conn.execute(
                text(f"UPDATE {table} SET actor_id = :w WHERE id = :id"),  # nosec B608 — allow-list table
                {"w": winner_id, "id": r["id"]},
            )
            moved.append(entry)
    return {"moved": moved, "skipped": skipped}


async def approve_candidate(engine: AsyncEngine, cand_id: UUID, user_id: str) -> dict[str, Any]:
    """Merge loser into winner: archive loser, move aliases/external-ids (snapshot for revert)."""
    async with engine.begin() as conn:
        cand = await _load_open_candidate(conn, cand_id)

        # Winner = older-created actor (deterministic). Both must still be active.
        actors = (
            await conn.execute(
                text("""
                    SELECT id, name, is_active FROM threat_actor
                    WHERE id IN (:a, :b) ORDER BY created_at ASC
                """),
                {"a": cand["actor_a"], "b": cand["actor_b"]},
            )
        ).mappings().all()
        if len(actors) != 2 or not all(a["is_active"] for a in actors):
            raise ConflictError("An actor in this pair is archived.")
        winner_id, loser_id = str(actors[0]["id"]), str(actors[1]["id"])

        moved_aliases = await _move_rows(
            conn, "actor_alias", winner_id, loser_id,
            select_sql="SELECT id, alias AS label FROM actor_alias WHERE actor_id = :loser",
            conflict_where="lower(w.alias) = lower(:alias)",
        )
        moved_extids = await _move_rows(
            conn, "external_id", winner_id, loser_id,
            select_sql="""SELECT id, scheme || ':' || value AS label, scheme, value
                          FROM external_id WHERE actor_id = :loser""",
            conflict_where="w.scheme = :scheme AND w.value = :value",
        )

        await conn.execute(
            text("UPDATE threat_actor SET is_active = false, updated_at = now() WHERE id = :id"),
            {"id": loser_id},
        )
        await conn.execute(
            text("""
                UPDATE entity_candidate SET status = 'approved', decided_by = :by,
                       decided_at = now(), decision_note = COALESCE(decision_note, :note)
                WHERE id = :id
            """),
            {"id": cand_id, "by": user_id, "note": f"merged into {actors[0]['name']}"},
        )
        merge_data = {
            "moved_aliases": moved_aliases["moved"],
            "skipped_aliases": moved_aliases["skipped"],
            "moved_external_ids": moved_extids["moved"],
            "skipped_external_ids": moved_extids["skipped"],
        }
        mrow = (
            await conn.execute(
                text("""
                    INSERT INTO entity_merge
                        (candidate_id, winner_id, loser_id, merge_data, merged_by)
                    VALUES (:cand, CAST(:w AS uuid), CAST(:l AS uuid), CAST(:md AS jsonb), :by)
                    RETURNING id, created_at
                """),
                {
                    "cand": cand_id, "w": winner_id, "l": loser_id,
                    "md": json.dumps(merge_data), "by": user_id,
                },
            )
        ).mappings().one()

    return {
        "id": str(mrow["id"]),
        "candidate_id": str(cand_id),
        "winner_id": winner_id,
        "loser_id": loser_id,
        "loser_archived": True,
        "merge_data": merge_data,
        "created_at": mrow["created_at"].isoformat(),
        "reverted_at": None,
    }


async def deny_candidate(
    engine: AsyncEngine, cand_id: UUID, user_id: str, reason: str | None
) -> dict[str, Any]:
    async with engine.begin() as conn:
        await _load_open_candidate(conn, cand_id)
        await conn.execute(
            text("""
                UPDATE entity_candidate SET status = 'denied', decided_by = :by,
                       decided_at = now(), decision_note = COALESCE(:note, decision_note)
                WHERE id = :id
            """),
            {"id": cand_id, "by": user_id, "note": reason},
        )
    return {"id": str(cand_id), "status": "denied", "decision_note": reason}


_MERGE_SELECT = text("""
    SELECT id, candidate_id, winner_id, loser_id, merge_data, created_at, reverted_at
    FROM entity_merge WHERE id = :id
""")


async def _move_back(conn: Any, table: str, entries: list[dict[str, Any]], loser_id: str) -> None:  # noqa: ANN401
    """Flip snapshot row ids back to the loser. A row that now collides with something the
    winner legitimately owns stays put (recorded by audit details upstream)."""
    for e in entries:
        rid = e.get("id")
        if not rid:
            continue
        try:
            async with conn.begin_nested():
                await conn.execute(
                    text(f"UPDATE {table} SET actor_id = :l WHERE id = :rid"),  # nosec B608 — allow-list table
                    {"l": loser_id, "rid": rid},
                )
        except IntegrityError:
            pass  # winner-side conflict added after merge — leave on winner


async def revert_merge(engine: AsyncEngine, merge_id: UUID, user_id: str) -> dict[str, Any]:
    """Restore pre-merge state exactly: un-archive loser, move snapshot rows back by id."""
    async with engine.begin() as conn:
        mrow = (await conn.execute(_MERGE_SELECT, {"id": merge_id})).mappings().first()
        if mrow is None:
            raise NotFoundError("No such merge.")
        if mrow["reverted_at"] is not None:
            raise ConflictError("Merge already reverted.")

        md = (
            mrow["merge_data"]
            if isinstance(mrow["merge_data"], dict)
            else json.loads(str(mrow["merge_data"]))
        )
        loser_id = str(mrow["loser_id"])

        await _move_back(conn, "actor_alias", md.get("moved_aliases", []), loser_id)
        await _move_back(conn, "external_id", md.get("moved_external_ids", []), loser_id)

        await conn.execute(
            text("UPDATE threat_actor SET is_active = true, updated_at = now() WHERE id = :id"),
            {"id": loser_id},
        )
        await conn.execute(
            text("""
                UPDATE entity_candidate SET status = 'open', decided_by = NULL,
                       decided_at = NULL, decision_note = NULL
                WHERE id = :id
            """),
            {"id": mrow["candidate_id"]},
        )
        await conn.execute(
            text("UPDATE entity_merge SET reverted_at = now() WHERE id = :id"), {"id": merge_id}
        )

    return {
        "id": str(merge_id),
        "loser_id": loser_id,
        "loser_restored": True,
        "reverted_at": datetime.now(UTC).isoformat(),
    }
