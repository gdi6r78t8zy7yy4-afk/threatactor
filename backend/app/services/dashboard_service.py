"""Widget registry + per-user dashboard layout (P5-04).

Layout writes are validated against the seeded widget registry at the API boundary and use
optimistic concurrency: a stale expected_version is refused with 409 rather than silently
clobbering another tab's work. Layouts are self-scoped — every query filters by user_id, so
no cross-user read or write path exists.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import ConflictError, ValidationError


def _decode_json(value: Any) -> Any:  # noqa: ANN401 — asyncpg hands JSONB back as text
    return json.loads(value) if isinstance(value, str) else value


async def list_widgets(engine: AsyncEngine) -> dict[str, Any]:
    async with engine.begin() as conn:
        rows = (
            await conn.execute(  # nosec B608 — const cols
                text("SELECT key, title, description, default_w, default_h,"
                     " schema_version, config FROM widget_definition ORDER BY key ASC")
            )
        ).mappings().all()

    items = []
    for r in rows:
        d = dict(r)
        d["config"] = _decode_json(d["config"])
        items.append(d)
    return {"total": len(items), "items": items}


async def get_layout(engine: AsyncEngine, user_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("SELECT layout, version FROM user_dashboard_layout"  # nosec B608 — const cols
                     " WHERE user_id = CAST(:u AS uuid)"), {"u": str(user_id)}
            )
        ).mappings().first()

    if row is None:
        return {"layout": [], "version": 0}
    return {"layout": _decode_json(row["layout"]), "version": int(row["version"])}


async def put_layout(
    engine: AsyncEngine, user_id: UUID, tiles: list[dict[str, Any]], expected_version: int
) -> dict[str, Any]:
    """Replace the caller's layout iff expected_version still matches; else 409."""
    keys = [t["widget_key"] for t in tiles]
    async with engine.begin() as conn:
        found = (
            await conn.execute(
                text("SELECT key FROM widget_definition"
                     " WHERE key = ANY(CAST(:keys AS text[]))"), {"keys": keys}
            )
        ).scalars().all()
        missing = set(keys) - {str(k) for k in found}
        if missing:
            raise ValidationError(
                f"Unknown widget_key(s) in layout: {', '.join(sorted(missing))}"
            )

        payload = json.dumps(tiles)
        updated = (
            await conn.execute(
                text("UPDATE user_dashboard_layout SET layout = CAST(:l AS jsonb),"
                     " version = version + 1 WHERE user_id = CAST(:u AS uuid)"
                     " AND version = :ev"),
                {"l": payload, "u": str(user_id), "ev": expected_version},
            )
        ).rowcount
        if updated == 0:
            exists = (
                await conn.execute(
                    text("SELECT 1 FROM user_dashboard_layout WHERE user_id = CAST(:u AS uuid)"),
                    {"u": str(user_id)},
                )
            ).first()
            if exists is not None or expected_version != 0:
                raise ConflictError(
                    "Dashboard layout changed since it was read — reload before saving."
                )
            await conn.execute(
                text("INSERT INTO user_dashboard_layout (user_id, layout, version)"
                     " VALUES (CAST(:u AS uuid), CAST(:l AS jsonb), 1)"),
                {"u": str(user_id), "l": payload},
            )

    return {"layout": tiles, "version": expected_version + 1}
