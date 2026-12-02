"""Diamond + Kill Chain service (P4-05).

Diamond instances form per-thread chains: previous_instance_id links a snapshot to its
predecessor and the thread identity must be consistent along the chain (cross-thread chaining
is refused with an explainable 422). Role links are validated against resolvable entity types
before insert so a diamond never points at nothing.

Kill Chain observations accept all three states symmetrically — 'absent'/'unassessable' rows
carry their observability note rather than being absent from the record. Seen-order sanity is
also a DB CHECK; service validation only produces the friendly 422 first.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import NotFoundError, ValidationError
from app.services.relationship_service import RESOLVABLE_TYPES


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


async def create_instance(
    engine: AsyncEngine,
    *,
    thread_id: UUID | None,
    previous_instance_id: UUID | None,
    confidence: str,
    complexity: int,
    multi_stage: bool,
    extension: str | None,
    roles: list[dict[str, Any]],
    user_id: UUID,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        prev_thread: str | None = None
        if previous_instance_id is not None:
            prev = (
                await conn.execute(
                    text("SELECT thread_id::text AS tid FROM diamond_instance WHERE id = :pid"),
                    {"pid": str(previous_instance_id)},
                )
            ).mappings().first()
            if prev is None:
                raise NotFoundError("Previous diamond instance not found.")
            prev_thread = str(prev["tid"])

        if thread_id is not None and prev_thread is not None and str(thread_id) != prev_thread:
            raise ValidationError(
                "thread_id must match the previous instance's thread when chaining."
            )
        resolved_thread = str(thread_id) if thread_id else (prev_thread or "")
        if not resolved_thread:  # new chain head without explicit thread → mint one
            row_tid = (
                await conn.execute(text("SELECT gen_random_uuid()::text AS tid"))
            ).scalar_one()
            resolved_thread = str(row_tid)

        for link in roles:
            await _resolve_entity(conn, str(link["entity_type"]), UUID(str(link["entity_id"])),
                                  f"Role '{link['role']}'")

        inst = (
            await conn.execute(
                text(
                    "INSERT INTO diamond_instance (thread_id, previous_instance_id, confidence,"
                    " complexity, multi_stage, extension, created_by)"
                    " VALUES (CAST(:tid AS uuid), :prev, :conf, :complexity, :multi,"
                    " :extension, :by) RETURNING id"
                ),
                {
                    "tid": resolved_thread,
                    "prev": str(previous_instance_id) if previous_instance_id else None,
                    "conf": confidence, "complexity": complexity, "multi": multi_stage,
                    "extension": extension, "by": str(user_id),
                },
            )
        ).scalar_one()

        for link in roles:
            await conn.execute(
                text(
                    "INSERT INTO diamond_role_link (instance_id, role, entity_type, entity_id)"
                    " VALUES (:i, :role, :et, :eid)"
                ),
                {
                    "i": str(inst), "role": link["role"],
                    "et": str(link["entity_type"]), "eid": str(link["entity_id"]),
                },
            )

    return await get_instance(engine, UUID(str(inst)))


async def _attach_roles(conn: Any, rows: list[dict[str, Any]]) -> None:  # noqa: ANN401
    ids = [str(r["id"]) for r in rows]
    if not ids:
        return
    link_rows = (
        await conn.execute(
            text(
                "SELECT instance_id::text AS iid, role, entity_type, entity_id::text AS eid"
                " FROM diamond_role_link WHERE instance_id = ANY(CAST(:ids AS uuid[]))"
                " ORDER BY role, entity_type"
            ),
            {"ids": ids},
        )
    ).mappings().all()
    by_inst: dict[str, list[dict[str, Any]]] = {}
    for lr in link_rows:
        by_inst.setdefault(str(lr["iid"]), []).append(
            {"role": lr["role"], "entity_type": lr["entity_type"], "entity_id": str(lr["eid"])}
        )
    for r in rows:
        r["roles"] = by_inst.get(str(r["id"]), [])


async def get_instance(engine: AsyncEngine, instance_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT id, thread_id, previous_instance_id, confidence, complexity,"  # nosec B608 — const cols
                    " multi_stage, extension, created_by, created_at FROM diamond_instance"
                    " WHERE id = :iid"
                ),
                {"iid": str(instance_id)},
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Diamond instance not found.")
        rows = [dict(row)]
        await _attach_roles(conn, rows)
    return rows[0]


async def list_instances(
    engine: AsyncEngine, *, thread_id: UUID | None = None, limit: int = 100
) -> dict[str, Any]:
    where = "WHERE thread_id = :tid" if thread_id else ""
    params: dict[str, Any] = {"limit": limit}
    if thread_id:
        params["tid"] = str(thread_id)
    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(f"SELECT count(*) AS n FROM diamond_instance {where}"),  # nosec B608 — const frags
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    "SELECT id, thread_id, previous_instance_id, confidence, complexity,"  # nosec B608 — const cols
                    " multi_stage, extension, created_by, created_at FROM diamond_instance"
                    f" {where} ORDER BY created_at ASC LIMIT :limit"  # nosec B608 — const frags
                ),
                params,
            )
        ).mappings().all()
        items = [dict(r) for r in rows]
        await _attach_roles(conn, items)
    return {"total": int(total), "items": items}


# --------------------------------------------------------------------------- kill chain


async def create_observation(
    engine: AsyncEngine,
    *,
    subject_type: str,
    subject_id: UUID,
    stage: str,
    observation_state: str,
    observability_note: str | None,
    first_seen: Any,  # noqa: ANN401 — datetime | None
    last_seen: Any,  # noqa: ANN401 — datetime | None
    uncertainty: str | None,
    defensive_intervention: str | None,
    user_id: UUID,
) -> dict[str, Any]:
    if first_seen and last_seen and first_seen > last_seen:
        raise ValidationError("first_seen must not be after last_seen.")

    async with engine.begin() as conn:
        await _resolve_entity(conn, subject_type, subject_id, "Subject")
        row = (
            await conn.execute(
                text(
                    "INSERT INTO killchain_observation (subject_type, subject_id, stage,"  # nosec B608 — const cols
                    " observation_state, observability_note, first_seen, last_seen, uncertainty,"
                    " defensive_intervention, created_by)"
                    " VALUES (:st, :si, :stage, :state, :note, :fs, :ls, :unc, :di, :by)"
                    " RETURNING id"
                ),
                {
                    "st": subject_type, "si": str(subject_id), "stage": stage,
                    "state": observation_state, "note": observability_note,
                    "fs": first_seen, "ls": last_seen, "unc": uncertainty,
                    "di": defensive_intervention, "by": str(user_id),
                },
            )
        ).scalar_one()

    async with engine.begin() as conn:
        row2 = (
            await conn.execute(
                text(
                    "SELECT id, subject_type, subject_id, stage, observation_state,"  # nosec B608 — const cols
                    " observability_note, first_seen, last_seen, uncertainty,"
                    " defensive_intervention, created_by, created_at"
                    " FROM killchain_observation WHERE id = :id"
                ),
                {"id": str(row)},
            )
        ).mappings().one()
    return dict(row2)


async def list_observations(
    engine: AsyncEngine,
    *,
    subject_type: str | None = None,
    subject_id: UUID | None = None,
    stage_filter: str | None = None,
    observation_state_filter: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit}
    filters = [
        ("subject_type", subject_type),
        ("stage", stage_filter),
        ("observation_state", observation_state_filter),
        ("subject_id", str(subject_id) if subject_id else None),
    ]
    for i, (col, val) in enumerate(filters):  # nosec B608 — fixed column names only
        if val is not None:
            clauses.append(f"{col} = :p{i}")
            params[f"p{i}"] = val
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with engine.begin() as conn:
        total = (
            await conn.execute(
                text(f"SELECT count(*) AS n FROM killchain_observation {where}"),  # nosec B608 — const frags
                params,
            )
        ).scalar_one()
        rows = (
            await conn.execute(
                text(
                    "SELECT id, subject_type, subject_id, stage, observation_state,"  # nosec B608 — const cols
                    " observability_note, first_seen, last_seen, uncertainty,"
                    " defensive_intervention, created_by, created_at"
                    f" FROM killchain_observation {where}"  # nosec B608 — const frags
                    " ORDER BY created_at DESC LIMIT :limit"
                ),
                params,
            )
        ).mappings().all()
    return {"total": int(total), "items": [dict(r) for r in rows]}
