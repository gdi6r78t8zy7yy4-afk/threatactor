"""Analytics read-models for Phase 5 visualisation (P5-03).

Two invariants govern everything here: archived actors never contribute to an aggregation
(a merged-away actor's targeting profile must not count twice), and enrichment is additive —
a record without NVD/EPSS rows still lists with nulls rather than vanishing from the overview.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine


async def campaign_timeline(engine: AsyncEngine) -> dict[str, Any]:
    """Involvement bounds per campaign, over links to *active* actors only.

    first/last_seen are the span of recorded involvement (actor_campaign.added_at), not a
    claim about when the campaign actually ran — the rationale belongs in the UI label.
    """
    async with engine.begin() as conn:
        campaigns = (
            await conn.execute(  # nosec B608 — const cols
                text("SELECT id::text AS id, name, is_active FROM campaign ORDER BY name ASC")
            )
        ).mappings().all()
        agg = (
            await conn.execute(
                text(
                    "SELECT ac.campaign_id::text AS cid,"  # nosec B608 — const cols
                    " min(ac.added_at) AS first_seen, max(ac.added_at) AS last_seen,"
                    " jsonb_agg(jsonb_build_object('id', ta.id::text, 'name', ta.name)"
                    " ORDER BY ta.name ASC) AS actors"
                    " FROM actor_campaign ac"
                    " JOIN threat_actor ta ON ta.id = ac.actor_id AND ta.is_active"
                    " GROUP BY ac.campaign_id"
                )
            )
        ).mappings().all()

    by_cid = {str(r["cid"]): r for r in agg}
    items = []
    for c in campaigns:
        a = by_cid.get(str(c["id"]))
        actors = list(a["actors"]) if a is not None and a["actors"] else []
        items.append({
            "id": str(c["id"]), "name": c["name"], "is_active": bool(c["is_active"]),
            "first_seen": a["first_seen"] if a else None,
            "last_seen": a["last_seen"] if a else None,
            "actors": actors,
        })
    return {"total": len(items), "items": items}


async def targeting_summary(engine: AsyncEngine, sector: str | None = None) -> dict[str, Any]:
    """Country/sector counts across active actors — merged-away profiles excluded.

    P5-07 map filter: with `sector`, country counts include only actors that target that
    sector; the sector list itself stays unfiltered so the picker never loses options.
    """
    async with engine.begin() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT t.target_kind::text AS kind, t.value,"  # nosec B608 — const cols
                    " count(*) AS n"
                    " FROM actor_target t JOIN threat_actor a ON a.id = t.actor_id"
                    " AND a.is_active"
                    " WHERE t.target_kind IN ('country', 'sector')"
                    "   AND (t.target_kind = 'sector'"
                    "        OR NOT :by_sector"
                    "        OR EXISTS ("
                    "            SELECT 1 FROM actor_target s"
                    "            WHERE s.actor_id = t.actor_id"
                    "              AND s.target_kind = 'sector' AND s.value = :sector))"
                    " GROUP BY t.target_kind, t.value"
                    " ORDER BY count(*) DESC, t.value ASC"
                ),
                {"by_sector": sector is not None, "sector": sector or ""},
            )
        ).mappings().all()

    out: dict[str, list[dict[str, Any]]] = {"countries": [], "sectors": []}
    key_by_kind = {"country": "countries", "sector": "sectors"}
    for r in rows:
        out[key_by_kind[str(r["kind"])]].append({"value": str(r["value"]), "count": int(r["n"])})
    return out


async def list_vulnerabilities(
    engine: AsyncEngine, *, q: str | None, ransomware: bool | None,
    kev: bool | None, limit: int, offset: int,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if q:
        clauses.append(
            "(v.cve_id ILIKE :q OR v.name ILIKE :q OR v.vendor ILIKE :q OR v.product ILIKE :q)"
        )
        params["q"] = f"%{q}%"
    if ransomware is not None:
        clauses.append("v.ransomware = :ransomware")
        params["ransomware"] = ransomware
    if kev is not None:
        clauses.append("(v.source_name = 'cisa-kev') = :kev")
        params["kev"] = kev
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""  # nosec B608 — const frags

    async with engine.begin() as conn:
        total = int((
            await conn.execute(
                text(f"SELECT count(*) AS n FROM known_vulnerability v {where}"), params  # nosec B608 — const frags
            )
        ).scalar_one())
        rows = (
            await conn.execute(
                text(
                    "SELECT v.id::text AS id, v.cve_id, v.vendor, v.product, v.name,"  # nosec B608 — const cols
                    " v.date_added, v.due_date, v.ransomware,"
                    " (v.source_name = 'cisa-kev') AS kev,"
                    " e.cvss_score, e.epss, e.epss_percentile"
                    " FROM known_vulnerability v"
                    " LEFT JOIN cve_enrichment e ON e.cve_id = v.cve_id"
                    f" {where}"  # nosec B608 — const frags
                    " ORDER BY v.date_added DESC, v.cve_id ASC LIMIT :limit OFFSET :offset"
                ),
                params,
            )
        ).mappings().all()

    return {"total": total, "items": [dict(r) for r in rows]}


async def top_actors(engine: AsyncEngine, dimension: str, limit: int) -> dict[str, Any]:
    """Batch activity ranking for the dashboard widget (P5-05).

    Mirrors scoring_service's activity formula exactly — min(100, 20 × kill-chain
    observations in last 90 days) — so the board and the per-actor threat score can never
    disagree. Inactive actors are excluded (archived actors never inflate an aggregation);
    zero-observation actors are honestly unassessable and absent rather than ranked at zero.
    """
    async with engine.begin() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT a.id::text AS actor_id, a.name,"  # nosec B608 — const cols
                    " count(k.id)::int AS n_obs"
                    " FROM threat_actor a"
                    " JOIN killchain_observation k"
                    "   ON k.subject_type = 'threat_actor' AND k.subject_id = a.id"
                    "  AND k.created_at >= now() - interval '90 days'"
                    " WHERE a.is_active"
                    " GROUP BY a.id, a.name"
                    " ORDER BY LEAST(100, 20 * count(k.id)) DESC, a.name ASC"
                    " LIMIT :lim"
                ),
                {"lim": limit},
            )
        ).mappings().all()

    items = [
        {
            "actor_id": r["actor_id"],
            "name": r["name"],
            "score": min(100, 20 * int(r["n_obs"])),
            "rationale": (
                f"{int(r['n_obs'])} kill-chain observation(s) in last 90 days × 20 pts"
                " (cap 100)"
            ),
        }
        for r in rows
    ]
    return {"dimension": dimension, "items": items}
