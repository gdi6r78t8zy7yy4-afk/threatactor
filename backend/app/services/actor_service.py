"""Actor domain service (P2-03): CRUD, search, sub-resources, archive semantics.

SQLAlchemy Core `text()` via the async engine — same pattern as auth_service. Uniqueness is
enforced by the DB; IntegrityError is translated to ConflictError so clients get the standard
409 envelope. Actors are archived (is_active=false), never hard-deleted (entity-resolution
policy). Search uses ILIKE over name + aliases, backed by the pg_trgm GIN index on alias text.

Cursor pagination: opaque base64url of "<lower(name)>\\x1f<id>"; row-value comparison keeps
ordering stable across pages.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, NotFoundError, ValidationError

ACTOR_COLS = "id, name, description, is_active, created_at, updated_at"


def _encode_cursor(name_lower: str, actor_id: UUID) -> str:
    raw = f"{name_lower}\x1f{actor_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[str, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        name_lower, _, actor_id = (
            base64.urlsafe_b64decode(padded.encode()).decode().partition("\x1f")
        )
        UUID(actor_id)  # validate shape before it reaches Postgres
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValidationError("Invalid pagination cursor.") from exc
    return name_lower, actor_id


async def _fetch_one(engine: AsyncEngine, stmt: str, **params: Any) -> dict[str, Any] | None:
    async with engine.connect() as conn:
        row = (await conn.execute(text(stmt), params)).mappings().first()
        return dict(row) if row else None


async def _fetch_write(engine: AsyncEngine, stmt: str, **params: Any) -> dict[str, Any] | None:
    """Execute an UPDATE ... RETURNING inside a committed transaction."""
    async with engine.begin() as conn:
        row = (await conn.execute(text(stmt), params)).mappings().first()
        return dict(row) if row else None


# --------------------------------------------------------------------------- actors


async def create_actor(engine: AsyncEngine, name: str, description: str | None) -> dict[str, Any]:
    stmt = text(
        "INSERT INTO threat_actor"  # nosec B608 — const cols; values bind via :params
        " (name, description) VALUES (:name, :description)"
        f" RETURNING {ACTOR_COLS}"
    )
    try:
        async with engine.begin() as conn:
            row = (
                await conn.execute(stmt, {"name": name, "description": description})
            ).mappings().one()
            return dict(row)
    except IntegrityError as exc:
        raise ConflictError(f"An actor named '{name}' already exists.") from exc


async def get_actor(engine: AsyncEngine, actor_id: UUID) -> dict[str, Any]:
    row = await _fetch_one(
        engine,
        f"SELECT {ACTOR_COLS} FROM threat_actor WHERE id = :id",  # nosec B608 — const cols only
        id=str(actor_id),
    )
    if row is None:
        raise NotFoundError("No such actor.")
    return row


async def update_actor(
    engine: AsyncEngine,
    actor_id: UUID,
    *,
    name: str | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    await get_actor(engine, actor_id)  # 404 before touching anything
    try:
        row = await _fetch_write(
            engine,
            "UPDATE threat_actor SET"  # nosec B608 — const cols; values bind via :params
            " name = COALESCE(:name, name),"
            " description = COALESCE(:description, description),"
            " updated_at = now()"
            f" WHERE id = :id RETURNING {ACTOR_COLS}",
            id=str(actor_id),
            name=name,
            description=description,
        )
    except IntegrityError as exc:
        raise ConflictError(f"An actor named '{name}' already exists.") from exc
    if row is None:  # concurrent archive/delete cannot occur (no delete path) but stay honest
        raise NotFoundError("No such actor.")
    return row


async def set_active(engine: AsyncEngine, actor_id: UUID, active: bool) -> dict[str, Any]:
    await get_actor(engine, actor_id)
    row = await _fetch_write(
        engine,
        "UPDATE threat_actor SET is_active = :active,"  # nosec B608 — const cols only
        " updated_at = now()"
        f" WHERE id = :id RETURNING {ACTOR_COLS}",
        id=str(actor_id),
        active=active,
    )
    if row is None:
        raise NotFoundError("No such actor.")
    return row


async def list_actors(
    engine: AsyncEngine,
    *,
    q: str | None = None,
    include_archived: bool = False,
    limit: int = 25,
    cursor: str | None = None,
) -> dict[str, Any]:
    params: dict[str, Any] = {"limit": limit + 1}
    where: list[str] = []
    if q:
        where.append(
            "(a.name ILIKE '%' || :q || '%' OR EXISTS (SELECT 1 FROM actor_alias al"
            " WHERE al.actor_id = a.id AND al.alias ILIKE '%' || :q || '%'))"
        )
        params["q"] = q
    if not include_archived:
        where.append("a.is_active")
    if cursor:
        name_lower, actor_id = _decode_cursor(cursor)
        where.append("(lower(a.name), a.id) > (CAST(:c_name AS text), CAST(:c_id AS uuid))")
        params["c_name"] = name_lower
        params["c_id"] = actor_id
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""

    sql = (
        "SELECT a.id, a.name, a.description, a.is_active,"  # nosec B608 — fixed fragments
        " a.created_at, a.updated_at, lower(a.name) AS _sort_name"
        f" FROM threat_actor a {where_sql}"
        " ORDER BY lower(a.name), a.id LIMIT :limit"
    )
    async with engine.connect() as conn:
        rows = [dict(r) for r in (await conn.execute(text(sql), params)).mappings().all()]

    next_cursor: str | None = None
    if len(rows) > limit:
        last = rows[limit - 1]
        next_cursor = _encode_cursor(last["_sort_name"], UUID(str(last["id"])))
        rows = rows[:limit]
    for r in rows:
        r.pop("_sort_name", None)
    return {"items": rows, "next_cursor": next_cursor}


# --------------------------------------------------------------------------- sub-resources

_SUB_TABLES: dict[str, tuple[str, str, str]] = {
    # kind -> (table, select columns beyond id, order-by clause)
    "aliases": ("actor_alias", "alias, source_name, source_url, note, collected_at", "alias"),
    "external_ids": ("external_id", "scheme, value, url", "scheme, value"),
    "motivations": (
        "actor_motivation",
        "motivation, status::text AS status, rationale",
        "motivation",
    ),
    "targets": (
        "actor_target",
        "target_kind::text AS target_kind, value, note",
        "target_kind, value",
    ),
    "capabilities": (
        "actor_capability",
        "name, tier_confidence::text AS tier_confidence, first_seen, last_seen, note",
        "name",
    ),
}


async def _ensure_actor(engine: AsyncEngine, actor_id: UUID) -> None:
    row = await _fetch_one(
        engine, "SELECT 1 AS x FROM threat_actor WHERE id = :id", id=str(actor_id)
    )
    if row is None:
        raise NotFoundError("No such actor.")


async def add_sub_resource(
    engine: AsyncEngine, kind: str, actor_id: UUID, columns: dict[str, Any]
) -> dict[str, Any]:
    table, selects, _ = _SUB_TABLES[kind]
    await _ensure_actor(engine, actor_id)
    col_names = ", ".join(columns)
    placeholders = ", ".join(f":{c}" for c in columns)
    stmt = text(
        f"INSERT INTO {table} (actor_id,"  # nosec B608 — fixed dict entries; :params bind values
        f" {col_names}) VALUES (:actor_id, {placeholders}) RETURNING id, {selects}"
    )
    try:
        async with engine.begin() as conn:
            row = (
                await conn.execute(stmt, {"actor_id": str(actor_id), **columns})
            ).mappings().one()
            return dict(row)
    except IntegrityError as exc:
        raise ConflictError("This entry already exists for the actor.") from exc


async def delete_sub_resource(
    engine: AsyncEngine, kind: str, actor_id: UUID, row_id: UUID
) -> None:
    table, _, _ = _SUB_TABLES[kind]
    await _ensure_actor(engine, actor_id)
    async with engine.begin() as conn:
        res = await conn.execute(
            text(
                f"DELETE FROM {table} WHERE id = :rid AND actor_id = :aid",  # nosec B608 — const table
            ),
            {"rid": str(row_id), "aid": str(actor_id)},
        )
    if res.rowcount == 0:
        raise NotFoundError("No such entry.")


async def get_actor_detail(engine: AsyncEngine, actor_id: UUID) -> dict[str, Any]:
    actor = await get_actor(engine, actor_id)
    async with engine.connect() as conn:
        for kind, (table, selects, order_by) in _SUB_TABLES.items():
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, {selects} FROM {table}"  # nosec B608 — fixed consts
                        f" WHERE actor_id = :aid ORDER BY {order_by}"
                    ),
                    {"aid": str(actor_id)},
                )
            ).mappings().all()
            actor[kind] = [dict(r) for r in rows]
    return actor
