"""Correlation rules (P4-04): deterministic scans minting capped, explainable candidate edges.

Rules are pure functions over existing tables yielding endpoint candidates; the scan layer owns
all invariants: undirected pairs are normalised before any check, suppression signatures are
honoured in both orientations, the partial unique index makes duplicates impossible even under
concurrency, and every minted row is 'suspected' + 'pending' with JSONB rule evidence. Nothing
here ever accepts an edge — acceptance is exclusively an analyst act (rule 1).

The current rule set is deliberately small: only signals computable from modelled data today.
Adding a rule means adding one RuleDef + generator; the scan machinery is unchanged.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine


@dataclass(frozen=True)
class RuleDef:
    id: str
    label: str
    edge_slug: str


RULES: tuple[RuleDef, ...] = (
    RuleDef(
        id="same-campaign",
        label="Materialize campaign membership as graph edges",
        edge_slug="same-campaign",
    ),
)


async def _campaign_membership(
    engine: AsyncEngine,
) -> AsyncIterator[tuple[str, str, dict[str, Any]]]:
    """Yield (actor_id, campaign_id, inputs) for every actor↔campaign membership."""
    async with engine.begin() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT ac.actor_id::text AS aid, ac.campaign_id::text AS cid,"
                    " a.name AS actor_name, c.name AS campaign_name, ac.note"
                    " FROM actor_campaign ac"
                    " JOIN threat_actor a ON a.id = ac.actor_id"
                    " JOIN campaign c ON c.id = ac.campaign_id"
                )
            )
        ).mappings().all()
    for r in rows:
        yield str(r["aid"]), str(r["cid"]), {
            "actor_name": r["actor_name"],
            "campaign_name": r["campaign_name"],
            "membership_note": r["note"],
        }


async def scan(engine: AsyncEngine) -> dict[str, Any]:
    created = 0
    skipped_suppressed = 0
    skipped_existing = 0

    for rule in RULES:
        async with engine.begin() as conn:
            etype = (
                await conn.execute(
                    text("SELECT id::text AS id FROM edge_type_registry WHERE slug = :slug"),
                    {"slug": rule.edge_slug},
                )
            ).mappings().first()
        if etype is None:  # pragma: no cover — registry seed ships with the migration
            continue

        gen = _campaign_membership(engine) if rule.id == "same-campaign" else None
        if gen is None:  # pragma: no cover — every RuleDef has a generator above
            continue

        async for src_id, dst_id, inputs in gen:
            # Minted rows keep the rule's natural orientation (actor→campaign) so the graph is
            # readable; generators are deterministic, so repeat scans hit the same key and the
            # partial unique index makes duplicates impossible. Suppression matches both ways.
            src_type, dst_type = "threat_actor", "campaign"

            async with engine.begin() as conn:
                suppressed = (
                    await conn.execute(
                        text(
                            "SELECT 1 FROM suppression_signature WHERE rule_id = :rule"
                            " AND ((src_type = :st AND src_id = :si AND dst_type = :dt"
                            "      AND dst_id = :di)"
                            "   OR (dst_type = :st AND dst_id = :si AND src_type = :dt"
                            "      AND src_id = :di))"
                        ),
                        {"rule": rule.id, "st": src_type, "si": src_id, "dt": dst_type,
                         "di": dst_id},
                    )
                ).first()
                if suppressed is not None:
                    skipped_suppressed += 1
                    continue

                evidence = json.dumps({"rule_id": rule.id, "inputs": inputs})
                inserted = (
                    await conn.execute(
                        text(
                            "INSERT INTO relationship (src_type, src_id, dst_type, dst_id,"
                            " edge_type_id, confidence, created_by, rule_evidence)"
                            " VALUES (:st, :si, :dt, :di, :et, 'suspected', :by,"
                            " CAST(:ev AS jsonb))"
                            " ON CONFLICT (edge_type_id, src_type, src_id, dst_type, dst_id)"
                            " WHERE created_by LIKE 'rule:%' DO NOTHING RETURNING id"
                        ),
                        {
                            "st": src_type, "si": src_id, "dt": dst_type, "di": dst_id,
                            "et": etype["id"], "by": f"rule:{rule.id}", "ev": evidence,
                        },
                    )
                ).first()
            if inserted is None:
                skipped_existing += 1
            else:
                created += 1

    return {
        "created": created,
        "skipped_suppressed": skipped_suppressed,
        "skipped_existing": skipped_existing,
        "rules": [{"id": r.id, "label": r.label} for r in RULES],
    }


def rule_definitions() -> list[dict[str, str]]:
    return [{"id": r.id, "label": r.label, "edge_slug": r.edge_slug} for r in RULES]
