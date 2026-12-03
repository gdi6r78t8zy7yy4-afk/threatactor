"""Graph feed for the relationship canvas (P5-01).

Truncation is a contract, not an accident: every node reports its true neighbour count
(`degree_total`) alongside what is actually rendered, so "showing N of M" is computable from
the payload alone and a canvas can never silently under-represent a neighbourhood. Rejected
and suppressed edges are invisible here by design — the review queue owns those; pending edges
appear with their state so analysts can act on the canvas itself.

Expansion is visited-set BFS (cycle guard: each node enters once) followed by an induced-edge
pass over included nodes, which closes triangles without re-adding nodes. All scans order by
(created_at, id), making renders deterministic across polls.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import NotFoundError

# Neighbours rendered per node before truncation flags the remainder (M in "N of M").
NEIGHBOUR_CAP = 5

_SCAN_SQL = text(
    "SELECT r.id, r.src_type, r.src_id, r.dst_type, r.dst_id,"  # nosec B608 — const cols
    " r.confidence::text AS confidence, r.review_state, e.slug AS edge_type, r.created_at"
    " FROM relationship r JOIN edge_type_registry e ON e.id = r.edge_type_id"
    " WHERE r.review_state IN ('accepted', 'pending')"
    "   AND ((r.src_type = :t AND r.src_id = CAST(:i AS uuid))"
    "     OR (r.dst_type = :t AND r.dst_id = CAST(:i AS uuid)))"
    " ORDER BY r.created_at ASC, r.id ASC"
)


async def _label(conn: Any, etype: str, eid: str) -> str | None:  # noqa: ANN401
    table = {"threat_actor": "threat_actor", "campaign": "campaign"}.get(etype)
    if table is None:  # pragma: no cover — registry restricts entity pairs to these two
        return None
    row = (
        await conn.execute(
            text(f"SELECT name FROM {table} WHERE id = CAST(:i AS uuid)"),  # nosec B608 — const table map
            {"i": eid},
        )
    ).scalar()
    return str(row) if row is not None else etype


async def actor_graph(engine: AsyncEngine, actor_id: UUID, depth: int) -> dict[str, Any]:
    """Actor-rooted convenience wrapper — the original P5-01 contract."""
    return await entity_graph(engine, "threat_actor", actor_id, depth)


_GRAPH_TABLES = {"threat_actor": "threat_actor", "campaign": "campaign"}


async def entity_graph(
    engine: AsyncEngine, etype: str, eid: UUID, depth: int
) -> dict[str, Any]:
    """Graph feed rooted at any canvas-resolvable entity (P5-06 expand affordance).

    Same truncation contract as the actor route: every node carries degree_total + truncated so
    "showing N of M" is computable from the payload alone.
    """
    table = _GRAPH_TABLES[etype]  # callers pass Literal types — unknown slugs never reach here
    async with engine.begin() as conn:
        root = (
            await conn.execute(
                text(f"SELECT name FROM {table} WHERE id = CAST(:i AS uuid)"),  # nosec B608 — const table map
                {"i": str(eid)},
            )
        ).scalar()
        if root is None:
            raise NotFoundError("Entity not found.")

        key_root = (etype, str(eid))
        nodes: dict[tuple[str, str], dict[str, Any]] = {
            key_root: {"id": str(eid), "type": etype, "label": str(root),
                       "truncated": False, "degree_total": 0}
        }
        order: list[tuple[str, str]] = [key_root]
        edges: dict[str, dict[str, Any]] = {}
        scans: dict[tuple[str, str], list[Any]] = {}

        async def scan(key: tuple[str, str]) -> list[Any]:  # noqa: ANN401
            if key not in scans:
                rows = (
                    await conn.execute(_SCAN_SQL, {"t": key[0], "i": key[1]})
                ).mappings().all()
                scans[key] = [dict(r) for r in rows]
            return scans[key]

        async def neighbours(key: tuple[str, str]) -> list[tuple[tuple[str, str], Any]]:
            out: list[tuple[tuple[str, str], Any]] = []
            for row in await scan(key):
                other = (str(row["dst_type"]), str(row["dst_id"])) \
                    if key == (str(row["src_type"]), str(row["src_id"])) \
                    else (str(row["src_type"]), str(row["src_id"]))
                out.append((other, row))
            return out

        frontier = [key_root]
        for _ in range(depth):
            nxt: list[tuple[str, str]] = []
            for key in frontier:
                rows = await neighbours(key)
                nodes[key]["degree_total"] = len({o for o, _ in rows})
                seen_new = 0
                for other, row in rows:
                    if other not in nodes:
                        if seen_new >= NEIGHBOUR_CAP:
                            continue
                        seen_new += 1
                        label = await _label(conn, other[0], other[1])
                        nodes[other] = {"id": other[1], "type": other[0],
                                        "label": label or other[0], "truncated": False,
                                        "degree_total": 0}
                        order.append(other)
                        nxt.append(other)
                    edges[str(row["id"])] = row
            frontier = nxt

        # Induced pass: include edges between already-included nodes (closes cycles visually)
        # and record honest degree totals for leaf nodes that were never expanded.
        for key in list(nodes):
            distinct = {o for o, _ in await neighbours(key)}
            nodes[key]["degree_total"] = len(distinct)
            for other, row in await neighbours(key):
                if other in nodes:
                    edges[str(row["id"])] = row

        shown: dict[tuple[str, str], int] = dict.fromkeys(nodes, 0)
        out_edges = []
        for row in sorted(edges.values(), key=lambda r: (r["created_at"], str(r["id"]))):
            s = (str(row["src_type"]), str(row["src_id"]))
            d = (str(row["dst_type"]), str(row["dst_id"]))
            shown[s] += 1
            shown[d] += 1
            out_edges.append({
                "id": str(row["id"]), "src_type": s[0], "src_id": s[1],
                "dst_type": d[0], "dst_id": d[1], "edge_type": row["edge_type"],
                "confidence": row["confidence"], "review_state": row["review_state"],
            })

        for key, node in nodes.items():
            node["truncated"] = node["degree_total"] > shown[key]

    return {
        "root_id": str(eid),
        "depth": depth,
        "nodes": [nodes[k] for k in order],
        "edges": out_edges,
        "truncated": any(n["truncated"] for n in nodes.values()),
    }
