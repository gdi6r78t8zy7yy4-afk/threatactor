"""TLP clearance filtering — THE enforcement point for marking-based read/export control.

Every service-layer function that returns domain records to a principal MUST pass results
through `filter_by_clearance` (or equivalent use of `passes_clearance`) before returning them.
Frontend-side hiding is never the control. Markings follow TLP:2024 ordering; unknown or
missing markings fail closed (ValueError) — an unmarked record must never leak.

Landing note (P1-05): domain entity tables arrive in Phase 2; repositories inherit this filter
by contract, and P1-07 CI greps service read paths for records returned without it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

_RANK: dict[str, int] = {"CLEAR": 0, "GREEN": 1, "AMBER": 2, "RED": 3}


def rank(markings: str) -> int:
    try:
        return _RANK[markings.upper()]
    except KeyError as exc:
        raise ValueError(f"unknown TLP marking: {markings!r}") from exc


def passes_clearance(record_tlp: str, clearance: str) -> bool:
    """True when a record marked `record_tlp` may be read by a user at `clearance`."""
    return rank(record_tlp) <= rank(clearance)


def filter_by_clearance[T: Mapping[str, Any]](records: Iterable[T], *, clearance: str) -> list[T]:
    """Keep only records whose 'tlp' marking is at or below the principal's clearance.

    Fail-closed: a record without a 'tlp' field raises — unmarked data must not be exposed
    through filtered reads; fix ingestion instead of relaxing this.
    """
    user_rank = rank(clearance)
    out: list[T] = []
    for rec in records:
        try:
            marking = rec["tlp"]
        except KeyError as exc:
            raise ValueError(
                "record without TLP marking cannot be exposed via filtered read"
            ) from exc
        if rank(str(marking)) <= user_rank:
            out.append(rec)
    return out
