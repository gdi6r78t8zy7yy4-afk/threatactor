"""Weight-set registry + threat scoring (P4-07).

Scoring never collapses into one opaque number: each dimension is computed separately from
modelled data with an explicit formula stated in its rationale, and dimensions with no inputs
come back null ("nothing on record") rather than a fabricated zero. The response pins the
weight-set version used so any displayed prioritisation is reproducible.

Weight sets are immutable once created; activation flips atomically inside one transaction and
the single-active rule is also a DB invariant (partial unique index). Values are relative
priorities in [0,1]; they need not sum to 1 — normalisation belongs to presentation, not to
what an analyst is allowed to save.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.errors import NotFoundError, ValidationError

DIMENSIONS = ("capability", "intent", "opportunity", "target_relevance", "activity")

# Latest analyst assessment confidence → intent proxy. Deliberately coarse: the platform does
# not model intent directly; it reports how firmly an analyst stands behind their statement.
_INTENT_PROXY = {
    "confirmed": 100, "almost_certain": 85, "highly_likely": 70,
    "probable": 55, "possibly": 35, "unlikely": 15,
}


async def list_weight_sets(engine: AsyncEngine) -> dict[str, Any]:
    async with engine.begin() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT id, version, weights, is_active, created_by, created_at"  # nosec B608 — const cols
                    " FROM weight_set ORDER BY version ASC"
                )
            )
        ).mappings().all()
    items = []
    for r in rows:
        d = dict(r)
        if isinstance(d["weights"], str):  # pragma: no cover — asyncpg text-typed jsonb guard
            d["weights"] = json.loads(d["weights"])
        items.append(d)
    return {"total": len(items), "items": items}


async def active_weight_set(engine: AsyncEngine) -> dict[str, Any]:
    async with engine.begin() as conn:
        row = (
            await conn.execute(
                text("SELECT version, weights FROM weight_set WHERE is_active")  # nosec B608 — const cols
            )
        ).mappings().first()
    if row is None:  # pragma: no cover — seed guarantees one active set
        raise NotFoundError("No active weight set configured.")
    return dict(row)


async def create_weight_set(
    engine: AsyncEngine, *, weights: dict[str, Any], activate: bool, user_id: UUID
) -> dict[str, Any]:
    missing = [d for d in DIMENSIONS if d not in weights]
    extra = [k for k in weights if k not in DIMENSIONS]
    if missing or extra:
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if extra:
            parts.append(f"unknown {', '.join(extra)}")
        raise ValidationError(
            f"Weights must carry exactly the five dimensions ({'; '.join(parts)})."
        )
    for k, v in weights.items():
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0.0 <= float(v) <= 1.0:
            raise ValidationError(f"Weight '{k}' must be a number between 0 and 1.")

    async with engine.begin() as conn:
        max_v = (
            await conn.execute(
                text("SELECT coalesce(max(version), 0) AS v FROM weight_set")
            )
        ).scalar_one()
        version = int(max_v) + 1
        if activate:
            await conn.execute(
                text("UPDATE weight_set SET is_active = false WHERE is_active")  # nosec B608 — const cols
            )
        row = (
            await conn.execute(
                text(
                    "INSERT INTO weight_set (version, weights, is_active, created_by)"  # nosec B608 — const cols
                    " VALUES (:v, CAST(:w AS jsonb), :a, :by) RETURNING id"
                ),
                {"v": version, "w": json.dumps(weights), "a": activate, "by": str(user_id)},
            )
        ).scalar_one()

    async with engine.begin() as conn:
        out = (
            await conn.execute(
                text(
                    "SELECT id, version, weights, is_active, created_by, created_at"  # nosec B608 — const cols
                    " FROM weight_set WHERE id = :id"
                ),
                {"id": str(row)},
            )
        ).mappings().one()
    d = dict(out)
    if isinstance(d["weights"], str):  # pragma: no cover
        d["weights"] = json.loads(d["weights"])
    return d


# --------------------------------------------------------------------------- scoring


def _dim(name: str, score: int | None, rationale: str) -> dict[str, Any]:
    return {"name": name, "score": score, "rationale": rationale}


async def threat_score(engine: AsyncEngine, actor_id: UUID) -> dict[str, Any]:
    async with engine.begin() as conn:
        actor = (
            await conn.execute(
                text("SELECT 1 FROM threat_actor WHERE id = :aid"), {"aid": str(actor_id)}
            )
        ).first()
        if actor is None:
            raise NotFoundError("Actor not found.")

        ws = (
            await conn.execute(
                text("SELECT version, weights FROM weight_set WHERE is_active")  # nosec B608 — const cols
            )
        ).mappings().one()

        n_map = int((
            await conn.execute(
                text("SELECT count(*) AS n FROM technique_mapping WHERE actor_id = :aid"),
                {"aid": str(actor_id)},
            )
        ).scalar_one())

        latest_ass = (
            await conn.execute(
                text(
                    "SELECT confidence FROM assessment WHERE actor_id = :aid"  # nosec B608 — const cols
                    " ORDER BY created_at DESC LIMIT 1"
                ),
                {"aid": str(actor_id)},
            )
        ).mappings().first()

        n_edges = int((
            await conn.execute(
                text(
                    "SELECT count(*) AS n FROM relationship WHERE review_state = 'accepted'"  # nosec B608 — const cols
                    " AND ((src_type = 'threat_actor' AND src_id = :aid)"
                    "   OR (dst_type = 'threat_actor' AND dst_id = :aid))"
                ),
                {"aid": str(actor_id)},
            )
        ).scalar_one())

        n_obs = int((
            await conn.execute(
                text(
                    "SELECT count(*) AS n FROM killchain_observation"  # nosec B608 — const cols
                    " WHERE subject_type = 'threat_actor' AND subject_id = :aid"
                    "   AND created_at >= now() - interval '90 days'"
                ),
                {"aid": str(actor_id)},
            )
        ).scalar_one())

    dims = [
        _dim(
            "capability",
            min(100, 20 * n_map) if n_map else None,
            f"{n_map} technique mapping(s) on record × 20 pts (cap 100)"
            + ("" if n_map else " — nothing recorded"),
        ),
        _dim(
            "intent",
            _INTENT_PROXY[str(latest_ass["confidence"])] if latest_ass else None,
            (
                f"latest analyst assessment confidence '{latest_ass['confidence']}' mapped via"
                " intent proxy"
                if latest_ass
                else "no analyst assessments on record — intent unassessable"
            ),
        ),
        _dim(
            "opportunity",
            min(100, 25 * n_edges) if n_edges else None,
            f"{n_edges} accepted relationship edge(s) involving actor × 25 pts (cap 100)"
            + ("" if n_edges else " — nothing recorded"),
        ),
        _dim(
            "target_relevance",
            None,
            "no organisational target profile configured — dimension unassessable until"
            " victimology inputs exist",
        ),
        _dim(
            "activity",
            min(100, 20 * n_obs) if n_obs else None,
            f"{n_obs} kill-chain observation(s) in last 90 days × 20 pts (cap 100)"
            + ("" if n_obs else " — nothing recorded"),
        ),
    ]

    return {
        "actor_id": actor_id,
        "weights_version": int(ws["version"]),
        # Weights are returned so consumers can build their own transparent prioritisation;
        # there is deliberately no composite number computed here.
        "weights": (
            ws["weights"] if isinstance(ws["weights"], dict)
            else json.loads(str(ws["weights"]))
        ),
        "dimensions": dims,
    }
