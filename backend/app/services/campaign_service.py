"""Campaign service (P4-02): named operations + actor membership with provenance.

No hard deletes: `set_active(False)` is the archive path so historical links survive. Name
uniqueness is case-insensitive via the lower() index; violations surface as 409.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, NotFoundError

_CAMPAIGN_COLS = (
    "id, name, description, is_active, created_by, created_at, updated_at"  # nosec B608 — const cols
)


async def create(
    engine: AsyncEngine, name: str, description: str | None, user_id: UUID
) -> dict[str, Any]:
    async with engine.begin() as conn:
        try:
            row = (
                await conn.execute(
                    text(
                        "INSERT INTO campaign (name, description, created_by)"  # nosec B608 — const cols; values bind via :params
                        f" VALUES (:name, :desc, :by) RETURNING {_CAMPAIGN_COLS}"
                    ),
                    {"name": name, "desc": description, "by": str(user_id)},
                )
            ).mappings().one()
        except IntegrityError as exc:
            raise ConflictError("A campaign with this name already exists.") from exc
    return dict(row)


async def update(
    engine: AsyncEngine,
    campaign_id: UUID,
    name: str | None = None,
    description: str | None = None,
    is_active: bool | None = None,
) -> dict[str, Any]:
    sets: list[str] = []
    params: dict[str, Any] = {"cid": str(campaign_id)}
    for col, val in (("name", name), ("description", description), ("is_active", is_active)):
        if val is not None:
            sets.append(f"{col} = :{col}")  # nosec B608 — fixed column names above
            params[col] = val
    if not sets:
        # Empty PATCH is a no-op — still 404 for an unknown campaign.
        async with engine.begin() as conn:
            cur = (
                await conn.execute(
                    text(f"SELECT {_CAMPAIGN_COLS} FROM campaign WHERE id = :cid"),  # nosec B608 — const cols
                    {"cid": str(campaign_id)},
                )
            ).mappings().first()
        if cur is None:
            raise NotFoundError("Campaign not found.")
        return dict(cur)

    async with engine.begin() as conn:
        try:
            row = (
                await conn.execute(
                    text(
                        f"UPDATE campaign SET {', '.join(sets)}, updated_at = now()"  # nosec B608 — const frags
                        f" WHERE id = :cid RETURNING {_CAMPAIGN_COLS}"
                    ),
                    params,
                )
            ).mappings().first()
        except IntegrityError as exc:
            raise ConflictError("A campaign with this name already exists.") from exc
    if row is None:
        raise NotFoundError("Campaign not found.")
    return dict(row)


async def get_detail(engine: AsyncEngine, campaign_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        camp = (
            await conn.execute(
                text(f"SELECT {_CAMPAIGN_COLS} FROM campaign WHERE id = :cid"),  # nosec B608 — const cols
                {"cid": str(campaign_id)},
            )
        ).mappings().first()
        if camp is None:
            raise NotFoundError("Campaign not found.")
        actors = (
            await conn.execute(
                text(
                    "SELECT a.id, a.name, ac.note, ac.added_by, ac.added_at"
                    " FROM actor_campaign ac JOIN threat_actor a ON a.id = ac.actor_id"
                    " WHERE ac.campaign_id = :cid ORDER BY a.name"
                ),
                {"cid": str(campaign_id)},
            )
        ).mappings().all()
    return {**dict(camp), "actors": [dict(r) for r in actors]}


async def list_campaigns(engine: AsyncEngine, limit: int = 100) -> dict[str, Any]:
    async with engine.begin() as conn:
        total = (await conn.execute(text("SELECT count(*) AS n FROM campaign"))).scalar_one()
        rows = (
            await conn.execute(
                text(
                    f"SELECT {_CAMPAIGN_COLS} FROM campaign ORDER BY created_at DESC"  # nosec B608 — const cols
                    " LIMIT :limit"
                ),
                {"limit": limit},
            )
        ).mappings().all()
    return {"total": int(total), "items": [dict(r) for r in rows]}


async def link_actor(
    engine: AsyncEngine, campaign_id: UUID, actor_id: UUID, note: str | None, user_id: UUID
) -> dict[str, Any]:
    async with engine.begin() as conn:
        camp = (
            await conn.execute(
                text("SELECT 1 FROM campaign WHERE id = :cid"), {"cid": str(campaign_id)}
            )
        ).first()
        if camp is None:
            raise NotFoundError("Campaign not found.")
        actor = (
            await conn.execute(
                text("SELECT name FROM threat_actor WHERE id = :aid"), {"aid": str(actor_id)}
            )
        ).mappings().first()
        if actor is None:
            raise NotFoundError("Actor not found.")
        try:
            row = (
                await conn.execute(
                    text(
                        "INSERT INTO actor_campaign (campaign_id, actor_id, note, added_by)"
                        " VALUES (:cid, :aid, :note, :by) RETURNING note, added_by, added_at"
                    ),
                    {"cid": str(campaign_id), "aid": str(actor_id), "note": note,
                     "by": str(user_id)},
                )
            ).mappings().one()
        except IntegrityError as exc:
            raise ConflictError("Actor is already linked to this campaign.") from exc
    return {"id": actor_id, "name": actor["name"], **dict(row)}


async def unlink_actor(engine: AsyncEngine, campaign_id: UUID, actor_id: UUID) -> None:
    async with engine.begin() as conn:
        result = await conn.execute(
            text("DELETE FROM actor_campaign WHERE campaign_id = :cid AND actor_id = :aid"),
            {"cid": str(campaign_id), "aid": str(actor_id)},
        )
        if result.rowcount == 0:
            raise NotFoundError("Link not found.")
