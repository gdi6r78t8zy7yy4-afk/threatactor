"""Report lifecycle (P6-01) with reference integrity (P6-02).

Published reports are frozen: content edits require an explicit re-draft so what was
distributed can never silently drift. Status transitions are the audited surface — every one
records the TLP verbatim at transition time (P6-03 builds export-boundary checks on top).

References are validated against real rows at write time and resolved to display labels at
read time only — a renamed actor must show through in every report that cites it, so labels
are never frozen into the body.
"""

from __future__ import annotations

import io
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
from app.core.tlp import rank

_COLS = (  # nosec B608 — const cols
    "SELECT id, title, report_type::text AS report_type, tlp::text AS tlp,"
    " status::text AS status, body, created_by, published_at, created_at, updated_at"
    " FROM report"
)
_RETURN_COLS = (  # nosec B608 — const cols
    "id, title, report_type::text AS report_type, tlp::text AS tlp,"
    " status::text AS status, body, created_by, published_at, created_at, updated_at"
)

# One label query per entity type; ids arrive as text[] and are cast server-side.
_LABEL_SQL: dict[str, str] = {
    "evidence": (  # nosec B608 — const cols
        "SELECT id, summary AS label FROM evidence WHERE id = ANY(CAST(:ids AS uuid[]))"
    ),
    "threat_actor": (  # nosec B608 — const cols
        "SELECT id, name AS label FROM threat_actor WHERE id = ANY(CAST(:ids AS uuid[]))"
    ),
    "campaign": (  # nosec B608 — const cols
        "SELECT id, name AS label FROM campaign WHERE id = ANY(CAST(:ids AS uuid[]))"
    ),
    "assessment": (  # nosec B608 — const cols
        "SELECT id, left(statement, 120) AS label FROM assessment"
        " WHERE id = ANY(CAST(:ids AS uuid[]))"
    ),
    # Relationship labels name the edge type and both endpoints where they are actors;
    # endpoint names come from live rows, so renames show through here too.
    "relationship": (  # nosec B608 — const cols
        "SELECT r.id AS id,"
        " e.slug || ': ' || COALESCE(sa.name, r.src_type) || ' → '"
        " || COALESCE(da.name, r.dst_type) AS label"
        " FROM relationship r JOIN edge_type_registry e ON e.id = r.edge_type_id"
        " LEFT JOIN threat_actor sa ON sa.id = r.src_id"
        " LEFT JOIN threat_actor da ON da.id = r.dst_id"
        " WHERE r.id = ANY(CAST(:ids AS uuid[]))"
    ),
}


def _decode(row: Any) -> dict[str, Any]:  # noqa: ANN401 — asyncpg hands JSONB back as text
    d = dict(row)
    body = d.pop("body")
    sections = json.loads(body) if isinstance(body, str) else body
    for sec in sections:
        sec.setdefault("references", [])
    d["sections"] = sections
    return d


def _collect_refs(sections_list: list[list[dict[str, Any]]]) -> dict[str, set[str]]:
    refs: dict[str, set[str]] = {}
    for sections in sections_list:
        for sec in sections:
            for ref in sec.get("references", []):
                refs.setdefault(str(ref["entity_type"]), set()).add(str(ref["entity_id"]))
    return refs


async def _evidence_tlps(conn: Any, ids: set[str]) -> dict[str, str]:  # noqa: ANN401
    if not ids:
        return {}
    rows = await conn.execute(
        text("SELECT id, tlp_marking::text AS tlp FROM evidence"  # nosec B608 — const cols
             " WHERE id = ANY(CAST(:ids AS uuid[]))"),
        {"ids": list(ids)},
    )
    return {str(r["id"]): str(r["tlp"]) for r in rows.mappings()}


async def _boundary_offenders(
    conn: Any, refs: dict[str, set[str]], report_tlp: str  # noqa: ANN401
) -> list[str]:
    """Evidence marked above the report's own marking — ordering from app.core.tlp only."""
    ev_tlps = await _evidence_tlps(conn, refs.get("evidence", set()))
    ceiling = rank(report_tlp)
    return sorted(
        f"evidence/{eid} marked {ev_tlps[eid]} exceeds report TLP {report_tlp}"
        for eid in ev_tlps if rank(ev_tlps[eid]) > ceiling
    )


async def _validate_refs(
    conn: Any, sections: list[dict[str, Any]], *, tlp: str  # noqa: ANN401
) -> None:
    tables = {
        "evidence": "evidence",
        "threat_actor": "threat_actor",
        "campaign": "campaign",
        "assessment": "assessment",
        "relationship": "relationship",
    }
    refs = _collect_refs([sections])
    for etype, ids in refs.items():
        table = tables[etype]  # closed vocabulary — no free-form identifiers reach SQL
        found = {
            str(r[0])
            for r in await conn.execute(
                text(f"SELECT id FROM {table} WHERE id = ANY(CAST(:ids AS uuid[]))"),  # nosec B608 — const table map
                {"ids": list(ids)},
            )
        }
        missing = sorted(ids - found)
        if missing:
            offenders = ", ".join(f"{etype}/{m}" for m in missing)
            raise ValidationError(f"Dangling report reference(s): {offenders}")

    violations = await _boundary_offenders(conn, refs, tlp)
    if violations:
        raise ValidationError("TLP boundary violation — " + "; ".join(violations))


async def _resolve_labels(
    conn: Any, sections_list: list[list[dict[str, Any]]], report_tlp: str  # noqa: ANN401
) -> None:
    """Attach display labels to every reference in place (read-time only).

    Defence-in-depth: evidence reclassified above the report's marking after drafting is
    filtered out of every render — a higher-marked ref must never appear in lower output.
    """
    refs = _collect_refs(sections_list)
    if not refs:
        return
    ev_tlps = await _evidence_tlps(conn, refs.get("evidence", set()))
    ceiling = rank(report_tlp)
    labels: dict[tuple[str, str], str] = {}
    for etype, ids in refs.items():
        rows = await conn.execute(text(_LABEL_SQL[etype]), {"ids": list(ids)})
        for r in rows.mappings():
            labels[(etype, str(r["id"]))] = str(r["label"])
    for sections in sections_list:
        for sec in sections:
            kept: list[dict[str, Any]] = []
            for ref in sec.get("references", []):
                etype = str(ref["entity_type"])
                if etype == "evidence" and rank(
                    ev_tlps.get(str(ref["entity_id"]), "RED")  # fail closed if row vanished
                ) > ceiling:
                    continue
                key = (etype, str(ref["entity_id"]))
                # Rows are validated at write time; a vanished entity still renders honestly.
                ref["label"] = labels.get(key, "(deleted)")
                kept.append(ref)
            sec["references"] = kept


async def create(
    engine: AsyncEngine, *, title: str, report_type: str, tlp: str, sections: list[dict[str, Any]],
    created_by: UUID,
) -> dict[str, Any]:
    async with engine.begin() as conn:
        await _validate_refs(conn, sections, tlp=tlp)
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
        decoded = _decode(row)
        await _resolve_labels(conn, [decoded["sections"]], decoded["tlp"])
    return decoded


async def get(engine: AsyncEngine, report_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text(f"{_COLS} WHERE id = CAST(:i AS uuid)"), {"i": str(report_id)}  # nosec B608 — const cols
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Report not found.")
        decoded = _decode(row)
        await _resolve_labels(conn, [decoded["sections"]], decoded["tlp"])
    return decoded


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
        items = [_decode(r) for r in rows]
        for it in items:  # each report has its own ceiling — resolve per item
            await _resolve_labels(conn, [it["sections"]], it["tlp"])
    return {"total": total, "items": items}


async def update(
    engine: AsyncEngine, report_id: UUID, *, title: str, report_type: str, tlp: str,
    sections: list[dict[str, Any]],
) -> dict[str, Any]:
    async with engine.begin() as conn:
        await _validate_refs(conn, sections, tlp=tlp)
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
        decoded = _decode(row)
        await _resolve_labels(conn, [decoded["sections"]], decoded["tlp"])
    return decoded


async def publish(engine: AsyncEngine, report_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("SELECT body::text AS b, tlp::text AS tlp FROM report"  # nosec B608 — const cols
                     " WHERE id = CAST(:i AS uuid) FOR UPDATE"), {"i": str(report_id)}
            )
        ).mappings().first()
        if row is None:
            raise NotFoundError("Report not found.")
        sections = json.loads(row["b"]) if isinstance(row["b"], str) else row["b"]
        if not sections:
            raise ValidationError("Cannot publish a report with no sections.")

        violations = await _boundary_offenders(conn, _collect_refs([sections]), row["tlp"])
        if violations:  # world moved under the draft — analyst must act, not us silently drop
            raise ConflictError("Cannot publish — " + "; ".join(violations))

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
    return await get(engine, report_id)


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

        await conn.execute(
            text("UPDATE report SET status = 'draft', updated_at = now()"  # nosec B608 — const cols
                 " WHERE id = CAST(:i AS uuid)"), {"i": str(report_id)}
        )
    return await get(engine, report_id)


# --------------------------------------------------------------------------- export (P6-04)


def render_markdown(report: dict[str, Any]) -> str:
    """Stdlib-only deterministic Markdown. TLP banner first — handling caveat precedes content."""
    lines = [f"**TLP:{report['tlp']}**", "", f"# {report['title']}", ""]
    for sec in report["sections"]:
        lines.append(f"## {sec['heading']}")
        lines.append("")
        lines.append(f"_**[{sec['kind']}]**_")  # kind label — readers never guess content type
        lines.append("")
        lines.append(sec["text"])
        refs = sec.get("references", [])
        if refs:
            lines += ["", "References:"]
            for ref in refs:
                lines.append(f"- {ref['entity_type']} `{ref['entity_id']}` — {ref['label']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report: dict[str, Any]) -> str:
    """Key order is part of the contract: tlp,title precede content; deterministic bytes."""
    obj = {
        "tlp": report["tlp"],
        "title": report["title"],
        "report_type": report["report_type"],
        "sections": [
            {
                "heading": sec["heading"],
                "kind": sec["kind"],
                "text": sec["text"],
                "references": [
                    {"entity_type": r["entity_type"], "entity_id": str(r["entity_id"]),
                     "label": r.get("label", "(deleted)")}
                    for r in sec.get("references", [])
                ],
            }
            for sec in report["sections"]
        ],
    }
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def export_blocks(report: dict[str, Any]) -> dict[str, Any]:
    """Single content model every renderer consumes — md/json/docx/pdf are four serialisations
    of the same blocks, so 'same rendered content' is structural, not a convention."""
    return {
        "tlp": report["tlp"],
        "title": report["title"],
        "sections": [
            {
                "heading": sec["heading"],
                "kind": sec["kind"],
                "text": sec["text"],
                "references": [
                    {"entity_type": r["entity_type"], "entity_id": str(r["entity_id"]),
                     "label": r.get("label", "(deleted)")}
                    for r in sec.get("references", [])
                ],
            }
            for sec in report["sections"]
        ],
    }


def render_docx(report: dict[str, Any]) -> bytes:
    """DOCX via python-docx. Same ordering contract as Markdown: TLP banner precedes content."""
    from docx import Document

    blocks = export_blocks(report)
    doc = Document()
    banner = doc.add_paragraph()
    banner.add_run(f"TLP:{blocks['tlp']}").bold = True  # handling caveat first, always
    doc.add_heading(blocks["title"], level=0)
    for sec in blocks["sections"]:
        doc.add_heading(sec["heading"], level=2)
        kind_p = doc.add_paragraph()
        kind_p.add_run(f"[{sec['kind']}]").bold = True  # kind label — readers never guess
        for para in sec["text"].splitlines():
            if para.strip():
                doc.add_paragraph(para)
        if sec["references"]:
            doc.add_paragraph("References:")
            for ref in sec["references"]:
                doc.add_paragraph(
                    f"{ref['entity_type']} `{ref['entity_id']}` — {ref['label']}"
                )
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def render_pdf(report: dict[str, Any]) -> bytes:
    """PDF via reportlab platypus. Text is escaped for the PDF markup; newlines become breaks."""
    from reportlab.lib.colors import HexColor
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    blocks = export_blocks(report)
    styles = getSampleStyleSheet()
    banner_style = styles["Normal"].clone("TlpBanner")
    banner_style.textColor = HexColor("#b45309")  # amber-700 — handling stays visible

    def para(text: str, style: Any) -> Paragraph:  # noqa: ANN401
        escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return Paragraph(escaped.replace("\n", "<br/>"), style)

    story: list[Any] = [para(f"TLP:{blocks['tlp']}", banner_style), Spacer(1, 8)]
    story.append(para(blocks["title"], styles["Title"]))
    for sec in blocks["sections"]:
        story.append(Spacer(1, 10))
        story.append(para(sec["heading"], styles["Heading2"]))
        story.append(para(f"[{sec['kind']}]", styles["Italic"]))
        story.append(para(sec["text"], styles["BodyText"]))
        if sec["references"]:
            story.append(para("References:", styles["Heading3"]))
            for ref in sec["references"]:
                story.append(
                    para(f"{ref['entity_type']} {ref['entity_id']} — {ref['label']}",
                         styles["ListBullet"])
                )
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=(595, 842)).build(story)  # A4 portrait, pt
    return buf.getvalue()


async def _get_published(engine: AsyncEngine, report_id: UUID) -> dict[str, Any]:
    """Published-only: drafts are unfinished analysis and must not leave the boundary."""
    report = await get(engine, report_id)  # TLP render filter (P6-03) applies here too
    if report["status"] != "published":
        raise ConflictError(f"Only published reports can be exported (status={report['status']}).")
    return report


async def export(engine: AsyncEngine, report_id: UUID, *, fmt: str) -> str:
    report = await _get_published(engine, report_id)
    return render_markdown(report) if fmt == "md" else render_json(report)


async def export_binary(engine: AsyncEngine, report_id: UUID, *, fmt: str) -> bytes:
    """docx/pdf share the published-only gate and the TLP-filtered read path — no bypass."""
    report = await _get_published(engine, report_id)
    return render_docx(report) if fmt == "docx" else render_pdf(report)
