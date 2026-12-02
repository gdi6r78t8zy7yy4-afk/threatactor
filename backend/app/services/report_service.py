"""Report lifecycle (P6-01).

Published reports are frozen: content edits require an explicit re-draft so what was
distributed can never silently drift. Status transitions are the audited surface — every one
records the TLP verbatim at transition time (P6-03 builds export-boundary checks on top).
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)

_COLS = (  # nosec B608 — const cols
    "SELECT id, title, report_type::text AS report_type, tlp::text AS tlp,"
    " status::text AS status, body, created_by, published_at, created_at, updated_at"
    " FROM report"
)
_RETURN_COLS = (  # nosec B608 — const cols
    "id, title, report_type::text AS report_type, tlp::text AS tlp,"
    " status::text AS status, body, created_by, published_at, created_at, updated_at"
)


def _decode(row: Any) -> dict[str, Any]:  # noqa: ANN401 — asyncpg hands JSONB back as text
    d = dict(row)
    body = d.pop("body")
    d["sections"] = json.loads(body) if isinstance(body, str) else body
    return d


async def create(
    engine: AsyncEngine, *, title: str, report_type: str, tlp: str, sections: list[dict[str, Any]],
    created_by: UUID,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("INSERT INTO report (title, report_type, tlp, body, created_by)"  # nosec B608 — const cols
                     " VALUES (:t, CAST(:rt AS report_type), CAST(:tlp AS tlp_marking),"
                     " CAST(:b AS jsonb), CAST(:cb AS uuid))"
                     f" RETURNING {_RETURN_COLS}"),
                {"t": title, "rt": report_type, "tlp": tlp,
                 "b": json.dumps(sections), "cb": str(created_by)},
            )
        ).mappings().one()
    return _decode(row)


async def get(engine: AsyncEngine, report_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(f"{_COLS} WHERE id = CAST(:i AS uuid)"), {"i": str(report_id)}  # nosec B608 — const cols
            )
        ).mappings().first()
    if row is None:
        raise NotFoundError("Report not found.")
    return _decode(row)


async def list_reports(
    engine: AsyncEngine, *, report_type: str | None, status: str | None, limit: int, offset: int
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if report_type:
        clauses.append("report_type = CAST(:rt AS report_type)")
        params["rt"] = report_type
    if status:
        clauses.append("status = CAST(:st AS report_status)")
        params["st"] = status
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""  # nosec B608 — const frags

    async with engine.begin() as conn:
        total = int((
            await conn.execute(
                text(f"SELECT count(*) FROM report {where}"), params  # nosec B608 — const frags
            )
        ).scalar_one())
        rows = (
            await conn.execute(
                text(
                    f"{_COLS} {where}"  # nosec B608 — const frags
                    " ORDER BY updated_at DESC, id ASC LIMIT :limit OFFSET :offset"
                ),
                params,
            )
        ).mappings().all()
    return {"total": total, "items": [_decode(r) for r in rows]}


async def update(
    engine: AsyncEngine, report_id: UUID, *, title: str, report_type: str, tlp: str,
    sections: list[dict[str, Any]],
) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("UPDATE report SET title = :t, report_type = CAST(:rt AS report_type),"
                     " tlp = CAST(:tlp AS tlp_marking), body = CAST(:b AS jsonb),"
                     " updated_at = now()"
                     " WHERE id = CAST(:i AS uuid) AND status = 'draft'"  # nosec B608 — const cols
                     f" RETURNING {_RETURN_COLS}"),
                {"t": title, "rt": report_type, "tlp": tlp, "b": json.dumps(sections),
                 "i": str(report_id)},
            )
        ).mappings().first()
        if row is None:
            exists = (
                await conn.execute(
                    text("SELECT status::text AS st FROM report WHERE id = CAST(:i AS uuid)"),
                    {"i": str(report_id)},
                )
            ).mappings().first()
            if exists is None:
                raise NotFoundError("Report not found.")
            raise ConflictError(
                f"Published reports are frozen — re-draft before editing (status={exists['st']})."
            )
    return _decode(row)


async def publish(engine: AsyncEngine, report_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("SELECT body::text AS b FROM report WHERE id = CAST(:i AS uuid)"
                     " FOR UPDATE"), {"i": str(report_id)}  # nosec B608 — const cols
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Report not found.")
        sections = json.loads(row["b"]) if isinstance(row["b"], str) else row["b"]
        if not sections:
            raise ValidationError("Cannot publish a report with no sections.")

        updated = (
            await conn.execute(
                text("UPDATE report SET status = 'published', published_at = now(),"  # nosec B608 — const cols
                     " updated_at = now() WHERE id = CAST(:i AS uuid)"
                     " AND status = 'draft' RETURNING"
                     f" {_RETURN_COLS}"), {"i": str(report_id)}
            )
        ).mappings().first()
    if updated is None:
        raise ConflictError("Report is already published.")
    return _decode(updated)


async def redraft(
    engine: AsyncEngine, report_id: UUID, *, actor_user_id: UUID, is_admin: bool
) -> dict[str, Any]:
    """Re-draft authority is author-or-admin — publication must not be undoable by peers."""
    async with engine.begin() as conn:
        current = (
            await conn.execute(
                text("SELECT status::text AS st, created_by FROM report"  # nosec B608 — const cols
                     " WHERE id = CAST(:i AS uuid) FOR UPDATE"), {"i": str(report_id)}
            )
        ).mappings().first()
        if current is None:
            raise NotFoundError("Report not found.")
        if current["st"] != "published":
            raise ConflictError(
                f"Only published reports can be re-drafted (status={current['st']})."
            )
        author = str(current["created_by"]) if current["created_by"] is not None else None
        if not is_admin and author != str(actor_user_id):
            raise PermissionDeniedError("Only the author or an admin may re-draft this report.")

        row = (
            await conn.execute(
                text("UPDATE report SET status = 'draft', updated_at = now()"  # nosec B608 — const cols
                     " WHERE id = CAST(:i AS uuid) RETURNING"
                     f" {_RETURN_COLS}"), {"i": str(report_id)}
            )
        ).mappings().one()
    return _decode(row)
