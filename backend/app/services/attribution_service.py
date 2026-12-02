"""Attribution service (P4-06): the only surface where attribution is expressed.

Structural validation of the ACH matrix happens here so stored matrices always speak to the
declared hypotheses: every rating column must name a declared hypothesis id, and any evidence
reference in a row must exist. Level changes are the single permitted mutation and never
without rationale — the audit trail carries the analyst's reasoning verbatim.

There is deliberately no function anywhere that turns a relationship edge into attribution;
edges record observations, statements record our judgement.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import NotFoundError, ValidationError

_STMT_COLS = (
    "id, question, subject_actor_id, level, hypotheses, ach_matrix,"  # nosec B608 — const cols
    " alternatives_considered, analyst_id, created_at, updated_at"
)


async def _check_evidence_exists(conn: Any, ids: list[str]) -> None:  # noqa: ANN401
    if not ids:
        return
    found = (
        await conn.execute(
            text("SELECT count(*) AS n FROM evidence WHERE id = ANY(CAST(:ids AS uuid[]))"),
            {"ids": ids},
        )
    ).scalar_one()
    if found != len(ids):
        raise NotFoundError("One or more evidence ids do not exist.")


async def create(
    engine: AsyncEngine,
    *,
    question: str,
    subject_actor_id: UUID,
    level: str,
    hypotheses: list[dict[str, Any]],
    ach_matrix: dict[str, Any] | None,
    alternatives_considered: str | None,
    evidence_ids: list[UUID],
    analyst_id: UUID,
) -> dict[str, Any]:
    hyp_ids = [str(h["id"]) for h in hypotheses]
    if len(set(hyp_ids)) != len(hyp_ids):
        raise ValidationError("Hypothesis ids must be unique.")

    matrix_rows: list[Any] = []
    if ach_matrix is not None:
        rows = ach_matrix.get("rows")
        if not isinstance(rows, list):  # pragma: no cover — defensive for malformed payloads
            raise ValidationError("ach_matrix.rows must be a list.")
        matrix_rows = rows

    async with engine.begin() as conn:
        actor = (
            await conn.execute(
                text("SELECT 1 FROM threat_actor WHERE id = :aid"), {"aid": str(subject_actor_id)}
            )
        ).first()
        if actor is None:
            raise NotFoundError("Subject actor does not exist.")

        unique_evidence = list(dict.fromkeys(str(e) for e in evidence_ids))
        await _check_evidence_exists(conn, unique_evidence)

        matrix_refs: list[str] = []
        for row in matrix_rows:
            ratings = row.get("ratings") if isinstance(row, dict) else None
            if not isinstance(ratings, dict):
                raise ValidationError("Each ach_matrix row needs a ratings object.")
            unknown = [k for k in ratings if str(k) not in hyp_ids]
            if unknown:
                raise ValidationError(
                    f"Matrix rates undeclared hypotheses: {', '.join(map(str, unknown))}."
                )
            ref = row.get("evidence_ref")
            if ref is not None:
                matrix_refs.append(str(ref))
        await _check_evidence_exists(conn, list(dict.fromkeys(matrix_refs)))

        stmt = (
            await conn.execute(
                text(
                    "INSERT INTO attribution_statement (question, subject_actor_id, level,"  # nosec B608 — const cols
                    " hypotheses, ach_matrix, alternatives_considered, analyst_id)"
                    " VALUES (:q, :actor, :level, CAST(:hyp AS jsonb), CAST(:matrix AS jsonb),"
                    " :alts, :analyst) RETURNING id"
                ),
                {
                    "q": question, "actor": str(subject_actor_id), "level": level,
                    "hyp": json.dumps(hypotheses),
                    "matrix": json.dumps(ach_matrix) if ach_matrix is not None else None,
                    "alts": alternatives_considered, "analyst": str(analyst_id),
                },
            )
        ).scalar_one()

        for ev in unique_evidence:
            await conn.execute(
                text("INSERT INTO attribution_statement_evidence (statement_id, evidence_id)"  # nosec B608 — const cols
                     " VALUES (:s, :e)"),
                {"s": str(stmt), "e": ev},
            )

    return await get_one(engine, UUID(str(stmt)))


async def _attach_evidence(conn: Any, rows: list[dict[str, Any]]) -> None:  # noqa: ANN401
    ids = [str(r["id"]) for r in rows]
    if not ids:
        return
    ev_rows = (
        await conn.execute(
            text(
                "SELECT statement_id::text AS sid, evidence_id::text AS eid"  # nosec B608 — const cols
                " FROM attribution_statement_evidence"
                " WHERE statement_id = ANY(CAST(:ids AS uuid[]))"
            ),
            {"ids": ids},
        )
    ).mappings().all()
    by_stmt: dict[str, list[str]] = {}
    for r in ev_rows:
        by_stmt.setdefault(str(r["sid"]), []).append(str(r["eid"]))
    for r in rows:
        r["evidence_ids"] = sorted(by_stmt.get(str(r["id"]), []))


async def get_one(engine: AsyncEngine, statement_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(f"SELECT {_STMT_COLS} FROM attribution_statement WHERE id = :sid"),  # nosec B608 — const cols
                {"sid": str(statement_id)},
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Attribution statement not found.")
        rows = [dict(row)]
        await _attach_evidence(conn, rows)
    return rows[0]


async def list_statements(
    engine: AsyncEngine, *, actor_id: UUID | None = None, limit: int = 100
) -> dict[str, Any]:
    where = "WHERE subject_actor_id = :actor" if actor_id else ""
    params: dict[str, Any] = {"limit": limit}
    if actor_id:
        params["actor"] = str(actor_id)
    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(f"SELECT count(*) AS n FROM attribution_statement {where}"),  # nosec B608 — const frags
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    f"SELECT {_STMT_COLS} FROM attribution_statement"  # nosec B608 — const cols
                    f" {where} ORDER BY created_at DESC LIMIT :limit"  # nosec B608 — const frags
                ),
                params,
            )
        ).mappings().all()
        items = [dict(r) for r in rows]
        await _attach_evidence(conn, items)
    return {"total": int(total), "items": items}


async def set_level(
    engine: AsyncEngine, statement_id: UUID, level: str, rationale: str | None
) -> dict[str, Any]:
    if not rationale:
        raise ValidationError("Level changes require a rationale.")
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(
                    "UPDATE attribution_statement SET level = :level, updated_at = now()"  # nosec B608 — const cols
                    " WHERE id = :sid RETURNING id"
                ),
                {"level": level, "sid": str(statement_id)},
            )
        ).first()
        if row is None:
            raise NotFoundError("Attribution statement not found.")
    return await get_one(engine, statement_id)
