"""Assessment lineage + protected-scope service (P2-04).

Supersede = insert a new row pointing at its predecessor; old rows are never mutated or
deleted, so full revision history stays queryable. "Current head" per actor = assessments no
other assessment supersedes. Evidence links validate existence up-front (404 on unknown ids)
and TLP markings are read back from evidence rows — never copied or downgraded (rule 5).
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, NotFoundError

ASSESSMENT_SELECT = """
    SELECT a.id, a.actor_id, a.statement, a.rationale, a.confidence::text AS confidence,
           a.assessor_type::text AS assessor_type, a.author_id, u.email AS author_email,
           a.supersedes_id, a.override_reason, a.weights_version, a.created_at
    FROM assessment a
    LEFT JOIN users u ON u.id = a.author_id
"""


async def _rows_to_assessments(
    engine: AsyncEngine, rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Attach evidence references (with TLP) to each assessment row."""
    if not rows:
        return []
    ids = [str(r["id"]) for r in rows]
    async with engine.connect() as conn:
        ev_rows = (
            await conn.execute(
                text(
                    "SELECT ae.assessment_id, e.id, e.summary, e.tlp_marking::text AS tlp_marking"
                    " FROM assessment_evidence ae JOIN evidence e ON e.id = ae.evidence_id"
                    " WHERE ae.assessment_id = ANY(CAST(:ids AS uuid[]))"
                    " ORDER BY ae.assessment_id, e.created_at"
                ),
                {"ids": ids},
            )
        ).mappings().all()
    by_assessment: dict[str, list[dict[str, Any]]] = {}
    for ev in ev_rows:
        by_assessment.setdefault(str(ev["assessment_id"]), []).append(
            {"id": ev["id"], "summary": ev["summary"], "tlp_marking": ev["tlp_marking"]}
        )
    for r in rows:
        r["evidence"] = by_assessment.get(str(r["id"]), [])
    return rows


async def create_assessment(
    engine: AsyncEngine,
    actor_id: UUID,
    *,
    statement: str,
    rationale: str,
    confidence: str,
    evidence_ids: list[UUID],
    supersedes_id: UUID | None,
    override_reason: str | None,
    author_id: str,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        actor = (
            await conn.execute(
                text("SELECT 1 AS x FROM threat_actor WHERE id = :id"), {"id": str(actor_id)}
            )
        ).first()
        if actor is None:
            raise NotFoundError("No such actor.")

        if supersedes_id is not None:
            parent = (
                await conn.execute(
                    text("SELECT actor_id FROM assessment WHERE id = :id"),
                    {"id": str(supersedes_id)},
                )
            ).mappings().first()
            if parent is None or str(parent["actor_id"]) != str(actor_id):
                raise NotFoundError("Assessment to supersede not found for this actor.")

        unique_evidence = list(dict.fromkeys(str(e) for e in evidence_ids))
        if unique_evidence:
            found = (
                await conn.execute(
                    text(
                        "SELECT count(*) AS n FROM evidence WHERE id = ANY(CAST(:ids AS uuid[]))"
                    ),
                    {"ids": unique_evidence},
                )
            ).mappings().one()
            if found["n"] != len(unique_evidence):
                raise NotFoundError("One or more evidence ids do not exist.")

        # P4-07 / KI-014: every assessment is pinned to the weight set active at creation —
        # history stays interpretable after later reconfiguration.
        active_ws = (
            await conn.execute(
                text("SELECT version FROM weight_set WHERE is_active")
            )
        ).scalar_one()

        row = (
            await conn.execute(
                text(
                    "INSERT INTO assessment (actor_id, statement, rationale, confidence,"
                    " assessor_type, author_id, supersedes_id, override_reason, weights_version)"
                    " VALUES (:actor_id, :statement, :rationale,"
                    " CAST(:confidence AS ic_confidence),"""
                    " 'human', :author_id, :supersedes_id, :override_reason, :wv)"
                    " RETURNING id"
                ),
                {
                    "actor_id": str(actor_id),
                    "statement": statement,
                    "rationale": rationale,
                    "confidence": confidence,
                    "author_id": author_id,
                    "supersedes_id": str(supersedes_id) if supersedes_id else None,
                    "override_reason": override_reason,
                    "wv": active_ws,
                },
            )
        ).mappings().one()

        for ev in unique_evidence:
            await conn.execute(
                text(
                    "INSERT INTO assessment_evidence (assessment_id, evidence_id)"
                    " VALUES (:a, :e)"
                ),
                {"a": str(row["id"]), "e": str(ev)},
            )

    fetched = await _fetch_assessments(engine, "WHERE a.id = :id", id=str(row["id"]))
    with_evidence = await _rows_to_assessments(engine, fetched)
    return with_evidence[0]


async def _fetch_assessments(
    engine: AsyncEngine, where_sql: str, **params: Any
) -> list[dict[str, Any]]:
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                text(f"{ASSESSMENT_SELECT} {where_sql} ORDER BY a.created_at DESC"), params
            )
        ).mappings().all()
    return [dict(r) for r in rows]


async def list_assessments(
    engine: AsyncEngine, actor_id: UUID, *, include_superseded: bool = False
) -> dict[str, Any]:
    where = "WHERE a.actor_id = :aid"
    if not include_superseded:
        # head = no other assessment points at it via supersedes_id
        where += " AND NOT EXISTS (SELECT 1 FROM assessment s WHERE s.supersedes_id = a.id)"
    rows = await _fetch_assessments(engine, where, aid=str(actor_id))
    return {"items": await _rows_to_assessments(engine, rows)}


# --------------------------------------------------------------------------- protected scopes


async def list_protected_scopes(engine: AsyncEngine) -> dict[str, Any]:
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT id, kind::text AS kind, value, note, created_at"
                    " FROM protected_scope ORDER BY kind, value"
                )
            )
        ).mappings().all()
    return {"items": [dict(r) for r in rows]}


async def add_protected_scope(
    engine: AsyncEngine, kind: str, value: str, note: str | None, created_by: str
) -> dict[str, Any]:
    try:
        async with engine.begin() as conn:
            row = (
                await conn.execute(
                    text(
                        "INSERT INTO protected_scope (kind, value, note, created_by)"
                        " VALUES (CAST(:kind AS target_kind), :value, :note, :by)"
                        " RETURNING id, kind::text AS kind, value, note, created_at"
                    ),
                    {"kind": kind, "value": value, "note": note, "by": created_by},
                )
            ).mappings().one()
            return dict(row)
    except IntegrityError as exc:
        raise ConflictError("This scope is already protected.") from exc


async def delete_protected_scope(engine: AsyncEngine, scope_id: UUID) -> None:
    async with engine.begin() as conn:
        res = await conn.execute(
            text("DELETE FROM protected_scope WHERE id = :id"), {"id": str(scope_id)}
        )
    if res.rowcount == 0:
        raise NotFoundError("No such protected scope.")
