"""TechniqueMapping service (P4-01): exact-row actor↔technique links with snapshots.

Granularity rule: a mapping stores exactly one catalog technique_id — parents never imply
children, so no expansion happens anywhere in this module. Display name and matrix are copied
from the catalog at creation time; later catalog changes only affect the `stale` flag computed
on read (deprecated row ⇒ stale), stored values are never rewritten.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, NotFoundError


async def _validate_evidence(conn: Any, evidence_ids: list[UUID]) -> None:
    unique = list(dict.fromkeys(str(e) for e in evidence_ids))
    if not unique:
        return
    found = (
        await conn.execute(
            text("SELECT count(*) AS n FROM evidence WHERE id = ANY(CAST(:ids AS uuid[]))"),
            {"ids": unique},
        )
    ).scalar_one()
    if found != len(unique):
        raise NotFoundError("One or more evidence ids do not exist.")


async def create_mapping(
    engine: AsyncEngine,
    actor_id: UUID,
    technique_id: str,
    tactic: str,
    author_user_id: UUID,
    first_seen: Any = None,
    last_seen: Any = None,
    evidence_ids: list[UUID] | None = None,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        actor = (
            await conn.execute(
                text("SELECT 1 FROM threat_actor WHERE id = :aid"), {"aid": str(actor_id)}
            )
        ).first()
        if actor is None:
            raise NotFoundError("Actor not found.")

        tech = (
            await conn.execute(
                text(
                    "SELECT technique_id, name, matrix, deprecated FROM attack_technique"
                    " WHERE technique_id = :tid"
                ),
                {"tid": technique_id},
            )
        ).mappings().first()
        if tech is None:
            raise NotFoundError("Technique not found in ATT&CK catalog.")

        await _validate_evidence(conn, evidence_ids or [])

        try:
            row = (
                await conn.execute(
                    text(
                        "INSERT INTO technique_mapping (actor_id, technique_id, technique_name,"
                        " matrix, tactic, inference_basis, author_id, first_seen, last_seen)"
                        " VALUES (:aid, :tid, :name, :matrix, :tactic, 'analyst', :author,"
                        " :first_seen, :last_seen)"
                        " RETURNING id, technique_name, matrix"
                    ),
                    {
                        "aid": str(actor_id),
                        "tid": technique_id,
                        "name": tech["name"],  # snapshot at mapping time
                        "matrix": tech["matrix"],
                        "tactic": tactic,
                        "author": str(author_user_id),
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                    },
                )
            ).mappings().one()
        except IntegrityError as exc:
            raise ConflictError(
                "This actor already has a mapping for this technique and tactic."
            ) from exc

        for ev in dict.fromkeys(str(e) for e in (evidence_ids or [])):
            await conn.execute(
                text(
                    "INSERT INTO technique_mapping_evidence (mapping_id, evidence_id)"
                    " VALUES (:m, :e)"
                ),
                {"m": str(row["id"]), "e": ev},
            )

    return {
        "id": row["id"],
        "actor_id": actor_id,
        "technique_id": technique_id,
        "technique_name": row["technique_name"],
        "matrix": row["matrix"],
        "tactic": tactic,
        "inference_basis": "analyst",
        "author_id": author_user_id,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "stale": bool(tech["deprecated"]),
        "evidence_ids": [str(e) for e in (evidence_ids or [])],
    }


async def list_mappings(engine: AsyncEngine, actor_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT m.id, m.actor_id, m.technique_id, m.technique_name, m.matrix,"
                    " m.tactic, m.inference_basis, m.author_id, m.first_seen, m.last_seen,"
                    " m.created_at,"
                    " COALESCE(t.deprecated, false) AS stale"
                    " FROM technique_mapping m"
                    " LEFT JOIN attack_technique t ON t.technique_id = m.technique_id"
                    " WHERE m.actor_id = :aid ORDER BY m.technique_id, m.tactic"
                ),
                {"aid": str(actor_id)},
            )
        ).mappings().all()

        items: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            ev = (
                await conn.execute(
                    text(
                        "SELECT evidence_id FROM technique_mapping_evidence"
                        " WHERE mapping_id = :m ORDER BY evidence_id"
                    ),
                    {"m": str(d["id"])},
                )
            ).scalars().all()
            d["evidence_ids"] = [str(e) for e in ev]
            items.append(d)
    return {"total": len(items), "items": items}


async def delete_mapping(engine: AsyncEngine, actor_id: UUID, mapping_id: UUID) -> None:
    async with engine.begin() as conn:
        result = await conn.execute(
            text("DELETE FROM technique_mapping WHERE id = :mid AND actor_id = :aid"),
            {"mid": str(mapping_id), "aid": str(actor_id)},
        )
        if result.rowcount == 0:
            raise NotFoundError("Mapping not found.")


# --------------------------------------------------------------------------- matrix feed (P5-02)

_OBSERVED_BASES = {"analyst", "source-asserted"}


async def attack_matrix(engine: AsyncEngine, actor_id: UUID) -> dict[str, Any]:
    """Two-channel matrix cells: observed vs inferred provenance, deprecated flagged.

    Grouping happens in Python over a deterministic scan — the row count is bounded by an
    actor's mappings, so SQL grouping would only obscure the channel semantics.
    """
    async with engine.begin() as conn:
        actor = (
            await conn.execute(
                text("SELECT 1 FROM threat_actor WHERE id = :aid"), {"aid": str(actor_id)}
            )
        ).first()
        if actor is None:
            raise NotFoundError("Actor not found.")

        rows = (
            await conn.execute(
                text(
                    "SELECT m.tactic, m.technique_id, m.technique_name,"  # nosec B608 — const cols
                    " m.inference_basis::text AS basis, t.deprecated"
                    " FROM technique_mapping m"
                    " JOIN attack_technique t ON t.technique_id = m.technique_id"
                    " WHERE m.actor_id = :aid"
                    " ORDER BY m.tactic ASC, m.technique_id ASC"
                ),
                {"aid": str(actor_id)},
            )
        ).mappings().all()

    tactics: dict[str, dict[str, dict[str, Any]]] = {}
    for r in rows:
        cells = tactics.setdefault(str(r["tactic"]), {})
        cell = cells.get(str(r["technique_id"]))
        if cell is None:
            cell = {
                "technique_id": str(r["technique_id"]),
                "technique_name": str(r["technique_name"]),
                "channels": set(),
                "mapping_count": 0,
                "deprecated": bool(r["deprecated"]),
            }
            cells[str(r["technique_id"])] = cell
        channel = "observed" if r["basis"] in _OBSERVED_BASES else "inferred"
        cell["channels"].add(channel)
        cell["mapping_count"] += 1

    return {
        "actor_id": actor_id,
        "tactics": [
            {
                "tactic": tactic,
                "techniques": [
                    {**cell, "channels": sorted(cell["channels"])}
                    for cell in sorted(tactics[tactic].values(), key=lambda c: c["technique_id"])
                ],
            }
            for tactic in sorted(tactics)
        ],
    }
