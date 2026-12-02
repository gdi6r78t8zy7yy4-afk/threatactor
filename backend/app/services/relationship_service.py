"""Relationship service (P4-03): typed edges validated against the edge-type registry.

Validation order matters for explainability: entity existence first (404), then structural
rules (self-loop, allowed pairs, tier ceiling, claim cap, evidence requirement) as 422 with a
specific message so analysts see *why* an edge was refused (rule 6). Rule-minted rows carry
created_by='rule:<id>'; the DB CHECK caps them at 'suspected' regardless of what this module
does. Rejecting/suppressing such an edge records a suppression signature so P4-04 scans can
never re-mint it — signatures upsert idempotently.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import NotFoundError, ValidationError

TIER_RANK = {"suspected": 0, "assessed": 1, "confirmed": 2}

# Entity types whose ids we can resolve against a table today; others are structurally valid
# (registry pairs may mention them) but not yet creatable through the API.
RESOLVABLE_TYPES = {"threat_actor", "campaign"}

_REL_COLS = (
    "r.id, r.src_type, r.src_id, r.dst_type, r.dst_id, e.slug AS edge_type,"  # nosec B608 — const cols
    " e.version AS edge_type_version, e.directionality, r.confidence, r.review_state,"
    " r.reviewer_id, r.reviewed_at, r.created_by, r.asserting_party, r.rationale,"
    " r.rule_evidence, r.created_at"
)


async def _resolve_entity(conn: Any, etype: str, eid: UUID, label: str) -> None:  # noqa: ANN401
    if etype not in RESOLVABLE_TYPES:
        raise ValidationError(f"Entity type '{etype}' is not resolvable yet.")
    table = "threat_actor" if etype == "threat_actor" else "campaign"
    found = (
        await conn.execute(
            text(f"SELECT 1 FROM {table} WHERE id = :eid"), {"eid": str(eid)}  # nosec B608 — fixed table names
        )
    ).first()
    if found is None:
        raise NotFoundError(f"{label} entity does not exist.")


async def create(
    engine: AsyncEngine,
    *,
    src_type: str,
    src_id: UUID,
    dst_type: str,
    dst_id: UUID,
    edge_slug: str,
    confidence: str,
    user_id: UUID,
    rationale: str | None = None,
    asserting_party: str | None = None,
    evidence_ids: list[UUID] | None = None,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        etype = (
            await conn.execute(
                text(
                    "SELECT id, allowed_pairs, tier_ceiling FROM edge_type_registry"
                    " WHERE slug = :slug"
                ),
                {"slug": edge_slug},
            )
        ).mappings().first()
        if etype is None:
            raise NotFoundError("Edge type not found in registry.")

        await _resolve_entity(conn, src_type, src_id, "Source")
        await _resolve_entity(conn, dst_type, dst_id, "Destination")

        if src_type == dst_type and str(src_id) == str(dst_id):
            raise ValidationError("Self-loops are not allowed.")

        pairs: dict[str, Any] = etype["allowed_pairs"]  # jsonb → dict
        allowed = [str(t) for t in (pairs.get(src_type) or [])]
        if dst_type not in allowed:
            raise ValidationError(
                f"Edge type '{edge_slug}' does not allow {src_type}→{dst_type}."
            )

        ceiling = str(etype["tier_ceiling"])
        if TIER_RANK[confidence] > TIER_RANK[ceiling]:
            raise ValidationError(
                f"Confidence '{confidence}' exceeds the '{edge_slug}' tier ceiling ('{ceiling}')."
            )
        if asserting_party and confidence != "suspected":
            raise ValidationError("Third-party claims are capped at 'suspected'.")

        unique_evidence = list(dict.fromkeys(str(e) for e in (evidence_ids or [])))
        if confidence == "confirmed" and not unique_evidence:
            raise ValidationError("'confirmed' requires at least one evidence reference.")
        if unique_evidence:
            found = (
                await conn.execute(
                    text("SELECT count(*) AS n FROM evidence WHERE id = ANY(CAST(:ids AS uuid[]))"),
                    {"ids": unique_evidence},
                )
            ).scalar_one()
            if found != len(unique_evidence):
                raise NotFoundError("One or more evidence ids do not exist.")

        row = (
            await conn.execute(
                text(
                    "INSERT INTO relationship (src_type, src_id, dst_type, dst_id,"
                    " edge_type_id, confidence, created_by, asserting_party, rationale)"
                    " VALUES (:st, :si, :dt, :di, :et, :conf, :by, :party, :rationale)"
                    " RETURNING id"
                ),
                {
                    "st": src_type, "si": str(src_id), "dt": dst_type, "di": str(dst_id),
                    "et": str(etype["id"]), "conf": confidence, "by": str(user_id),
                    "party": asserting_party, "rationale": rationale,
                },
            )
        ).scalar_one()

        for ev in unique_evidence:
            await conn.execute(
                text("INSERT INTO relationship_evidence (relationship_id, evidence_id)"
                     " VALUES (:r, :e)"),
                {"r": str(row), "e": ev},
            )

    return await get_one(engine, UUID(str(row)))


async def _attach_evidence(conn: Any, rows: list[dict[str, Any]]) -> None:  # noqa: ANN401
    ids = [str(r["id"]) for r in rows]
    if not ids:
        return
    ev_rows = (
        await conn.execute(
            text(
                "SELECT relationship_id::text AS rid, evidence_id::text AS eid"
                " FROM relationship_evidence WHERE relationship_id = ANY(CAST(:ids AS uuid[]))"
            ),
            {"ids": ids},
        )
    ).mappings().all()
    by_rel: dict[str, list[str]] = {}
    for r in ev_rows:
        by_rel.setdefault(str(r["rid"]), []).append(str(r["eid"]))
    for r in rows:
        r["evidence_ids"] = sorted(by_rel.get(str(r["id"]), []))


async def get_one(engine: AsyncEngine, rel_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(
                    f"SELECT {_REL_COLS} FROM relationship r"  # nosec B608 — const cols
                    " JOIN edge_type_registry e ON e.id = r.edge_type_id WHERE r.id = :rid"
                ),
                {"rid": str(rel_id)},
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Relationship not found.")
        rows = [dict(row)]
        await _attach_evidence(conn, rows)
    return rows[0]


async def list_relationships(
    engine: AsyncEngine,
    *,
    src_type: str | None = None,
    src_id: UUID | None = None,
    dst_type: str | None = None,
    dst_id: UUID | None = None,
    edge_slug: str | None = None,
    review_state_filter: str | None = None,
    confidence_filter: str | None = None,
    created_by_prefix: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit}
    filters = [
        ("r.src_type", src_type), ("r.dst_type", dst_type),
        ("e.slug", edge_slug), ("r.review_state", review_state_filter),
        ("r.confidence", confidence_filter),
        ("r.src_id", str(src_id) if src_id else None),
        ("r.dst_id", str(dst_id) if dst_id else None),
    ]
    if created_by_prefix is not None:
        clauses.append("r.created_by LIKE :prefix")  # nosec B608 — fixed column name
        params["prefix"] = f"{created_by_prefix}%"
    for i, (col, val) in enumerate(filters):  # nosec B608 — fixed column names only
        if val is not None:
            clauses.append(f"{col} = :p{i}")
            params[f"p{i}"] = val
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(
                    "SELECT count(*) AS n FROM relationship r"  # nosec B608 — const frags; binds only
                    " JOIN edge_type_registry e ON e.id = r.edge_type_id " + where
                ),
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    f"SELECT {_REL_COLS} FROM relationship r"  # nosec B608 — const cols
                    " JOIN edge_type_registry e ON e.id = r.edge_type_id"
                    f" {where} ORDER BY r.created_at DESC LIMIT :limit"  # nosec B608 — const frags
                ),
                params,
            )
        ).mappings().all()
        items = [dict(r) for r in rows]
        await _attach_evidence(conn, items)
    return {"total": int(total), "items": items}


async def review(
    engine: AsyncEngine, rel_id: UUID, decision: str, user_id: UUID
) -> dict[str, Any]:
    state = {"accept": "accepted", "reject": "rejected", "suppress": "suppressed"}[decision]
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(
                    "UPDATE relationship SET review_state = :state, reviewer_id = :by,"
                    " reviewed_at = now(), updated_at = now()"
                    " WHERE id = :rid RETURNING created_by"
                ),
                {"state": state, "by": str(user_id), "rid": str(rel_id)},
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Relationship not found.")

        # Dismissed rule edges must never be re-minted — record the signature idempotently.
        created_by = str(row["created_by"])
        if decision in ("reject", "suppress") and created_by.startswith("rule:"):
            edge = (
                await conn.execute(
                    text(
                        "SELECT r.src_type, r.src_id, r.dst_type, r.dst_id"
                        " FROM relationship r WHERE r.id = :rid"
                    ),
                    {"rid": str(rel_id)},
                )
            ).mappings().one()
            await conn.execute(
                text(
                    "INSERT INTO suppression_signature (rule_id, src_type, src_id,"
                    " dst_type, dst_id) VALUES (:rule, :st, :si, :dt, :di)"
                    " ON CONFLICT ON CONSTRAINT uq_suppression_signature_key DO NOTHING"
                ),
                {
                    "rule": created_by[len("rule:"):],
                    "st": edge["src_type"], "si": str(edge["src_id"]),
                    "dt": edge["dst_type"], "di": str(edge["dst_id"]),
                },
            )
    return await get_one(engine, rel_id)
